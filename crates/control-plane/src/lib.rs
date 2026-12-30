//! Oxide control plane: the account/device/server registry and API.
//!
//! Clients create an anonymous account, list servers, and register a device public key
//! (getting an assigned tunnel IP back). Servers poll their peer list. This is the
//! "Nord-scale" layer — the tunnel crypto itself lives in `wg-core`.
//!
//! The router is built by [`app`] so integration tests can mount it in-process without
//! binding a socket.

pub mod db;
pub mod error;
pub mod ip_alloc;
mod limit;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ipnet::IpNet;
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use tower_http::timeout::TimeoutLayer;

use oxide_common::account::{generate_account_number, is_valid_account_number};
use oxide_common::api::{
    AdminAddServerRequest, AdminAddServerResponse, AdminOverview, AdminServerInfo,
    AdminServersResponse, CreateAccountResponse, HeartbeatRequest, MeshListResponse, MeshPeer,
    MeshRegisterRequest, MeshRegisterResponse, MultihopRegisterRequest, PeerEntry,
    PeerListResponse, RegisterDeviceRequest, RegisterDeviceResponse, RelayEntry, RelayListResponse,
    RemoveDevicesRequest, RemoveDevicesResponse, RenewDeviceRequest, RotateTokenResponse,
    ServerConnection, ServerInfo, ServerListResponse, VersionResponse, API_VERSION, DEVICE_HEADER,
};
use oxide_common::{PublicKey, SecretKey, TransportKind};

use db::{Db, DbRow, Val};
use error::{ApiResult, AppError};
use limit::{Limiter, ServerAuth};

/// A server is considered unhealthy if its last heartbeat is older than this. A server
/// that has *never* heartbeated is treated as healthy (it may not run the heartbeat
/// loop); once it starts, staleness applies.
const SERVER_STALE_SECS: i64 = 90;

/// Columns selected when building a [`ServerInfo`].
const SERVER_COLUMNS: &str =
    "id, public_key, endpoint, country, city, capacity, active_peers, last_heartbeat, pq_public_key";

/// Columns selected when building an [`AdminServerInfo`] (operator view: adds transport,
/// feature flags, and bandwidth totals).
const ADMIN_SERVER_COLUMNS: &str = "id, endpoint, country, city, capacity, active_peers, \
    last_heartbeat, transport, daita, obfuscation_key, pq_public_key, tx_bytes_total, \
    rx_bytes_total, daita_tx_real, daita_tx_cover, daita_rx_cover_dropped, decap_probes, \
    obfs_decode_failures, decoy_forwards, created_at";

/// Maximum number of requests from one client in [`RATE_WINDOW`]. Protects the account numbers
/// from a brute-force search. Requests from the VPN servers have no limit, because a client must
/// not be able to use the limit of a server. The limit applies to their requests that fail.
const RATE_MAX: u32 = 60;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const ACCOUNT_WINDOW: Duration = Duration::from_secs(3600);
const DEVICE_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// The control plane removes a device that no client used for this time.
pub const DEVICE_IDLE_SECS: i64 = 30 * DAY;
const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
const DAY: i64 = 24 * 3600;
/// Reject request bodies larger than this (JSON API — nothing is big).
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Drop requests that take longer than this.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Limits that an operator can change.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Devices of one account on all VPN servers together. An account is free, so without this
    /// limit one person can use all the addresses of a server.
    pub devices: u32,
    /// Mesh devices of one account.
    pub mesh_devices: u32,
    /// New accounts from one client address in one hour.
    pub accounts_per_hour: u32,
    /// New devices (VPN and mesh, of all accounts) from one client address in 24 hours. Without
    /// this limit, one address can make accounts until a server has no free tunnel address.
    pub new_devices_per_day: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            devices: 16,
            mesh_devices: 32,
            accounts_per_hour: 10,
            new_devices_per_day: 64,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: Db,
    limits: Limits,
    requests: Arc<Limiter>,
    new_accounts: Arc<Limiter>,
    new_devices: Arc<Limiter>,
    server_auth: Arc<ServerAuth>,
    /// Proxies whose `X-Forwarded-For` header counts.
    trusted_proxies: Arc<[IpNet]>,
    /// Admin bearer token gating remote server provisioning. `None` disables the admin API.
    admin_token: Option<Arc<String>>,
}

impl AppState {
    pub fn new(pool: Db) -> Self {
        let limits = Limits::default();
        AppState {
            pool,
            limits,
            requests: Arc::new(Limiter::new(RATE_MAX, RATE_WINDOW)),
            new_accounts: Arc::new(Limiter::new(limits.accounts_per_hour, ACCOUNT_WINDOW)),
            new_devices: Arc::new(Limiter::new(limits.new_devices_per_day, DEVICE_WINDOW)),
            server_auth: Arc::new(ServerAuth::new(RATE_MAX, RATE_WINDOW)),
            trusted_proxies: Arc::new([]),
            admin_token: None,
        }
    }

    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self.new_accounts = Arc::new(Limiter::new(limits.accounts_per_hour, ACCOUNT_WINDOW));
        self.new_devices = Arc::new(Limiter::new(limits.new_devices_per_day, DEVICE_WINDOW));
        self
    }

    /// Use the `X-Forwarded-For` header of requests from these addresses.
    pub fn with_trusted_proxies(mut self, proxies: Vec<IpNet>) -> Self {
        self.trusted_proxies = proxies.into();
        self
    }

    /// Enable the admin API (remote `add-server`) with this bearer token.
    pub fn with_admin_token(mut self, token: Option<String>) -> Self {
        self.admin_token = token.map(Arc::new);
        self
    }
}

/// The address of the client, for the limits in the handlers. `None` if the peer address is not
/// available (a test that mounts the router with no connect info).
#[derive(Clone, Copy)]
struct ClientIp(Option<IpAddr>);

/// Limit the requests of each client. There is no limit if there is no [`ClientIp`].
async fn rate_limit(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>();
    let client = peer.map(|peer| {
        let peer = peer.0.ip();
        if state.trusted_proxies.is_empty() && req.headers().contains_key("x-forwarded-for") {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    %peer,
                    "a proxy sends requests, but --trusted-proxy is not set: all its clients \
                     share one rate limit"
                );
            });
        }
        limit::client_ip(peer, req.headers(), &state.trusted_proxies)
    });
    req.extensions_mut().insert(ClientIp(client));
    let Some(client) = client else {
        return next.run(req).await;
    };

    let refused = || AppError::TooManyRequests("rate limit exceeded".into()).into_response();
    let now = Instant::now();
    if req.uri().path().starts_with("/v1/internal/") {
        let token = bearer(req.headers());
        if !state.server_auth.allow(client, token.as_deref(), now) {
            return refused();
        }
        let answer = next.run(req).await;
        state
            .server_auth
            .record(client, token, answer.status(), now);
        return answer;
    }
    let mut allowed = state.requests.allow(client, now);
    if req.uri().path() == "/v1/accounts" {
        allowed = allowed && state.new_accounts.allow(client, now);
    }
    if !allowed {
        return refused();
    }
    next.run(req).await
}

/// Count a new device of this client.
fn allow_new_device(state: &AppState, client: ClientIp) -> ApiResult<()> {
    match client.0 {
        Some(ip) if !state.new_devices.allow(ip, Instant::now()) => {
            Err(AppError::TooManyRequests(format!(
                "this address registered {} new devices in 24 hours; try again later",
                state.limits.new_devices_per_day
            )))
        }
        _ => Ok(()),
    }
}

/// Build the API router.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/version", get(version))
        .route("/metrics", get(metrics))
        .route("/v1/accounts", post(create_account))
        .route("/v1/servers", get(list_servers))
        .route("/v1/servers/best", get(best_server))
        .route("/v1/devices", post(register_device))
        .route("/v1/devices/multihop", post(register_device_multihop))
        .route("/v1/devices/renew", post(renew_device))
        .route("/v1/devices/remove", post(remove_devices))
        .route("/v1/mesh/register", post(mesh_register))
        .route("/v1/mesh", get(mesh_list))
        .route(
            "/v1/admin/servers",
            post(admin_add_server).get(admin_list_servers),
        )
        .route("/v1/admin/overview", get(admin_overview))
        .route(
            "/v1/admin/servers/:id/rotate-token",
            post(admin_rotate_token),
        )
        .route("/v1/internal/servers/:id/peers", get(list_peers))
        .route("/v1/internal/servers/:id/relays", get(list_relays))
        .route("/v1/internal/servers/:id/heartbeat", post(server_heartbeat))
        // Outer-to-inner: rate limit, then body-size cap, then request timeout.
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .with_state(state)
}

/// Serve the API on an already-bound listener until the process exits. Uses connect
/// info so the per-IP rate limiter can see the client address. Convenience so callers
/// (and tests) don't need to depend on `axum` directly. Also removes the idle devices, and warns
/// about the servers in the database that clients cannot use.
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> std::io::Result<()> {
    match check_servers(&state.pool).await {
        Ok(warnings) => {
            for (server, problem) in warnings {
                tracing::warn!(%server, "{problem}");
            }
        }
        Err(e) => tracing::warn!(error = ?e, "could not check the servers in the database"),
    }
    let pool = state.pool.clone();
    let purge = async move {
        let mut tick = tokio::time::interval(PURGE_INTERVAL);
        loop {
            tick.tick().await;
            match purge_idle_devices(&pool, db::now_unix()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(devices = n, "removed idle devices"),
                Err(e) => tracing::warn!(error = %e, "could not remove idle devices"),
            }
        }
    };
    let api = app(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::select! {
        r = async { axum::serve(listener, api).await } => r,
        () = purge => unreachable!("the purge loop does not end"),
    }
}

/// Remove the devices that no client used for [`DEVICE_IDLE_SECS`]. Their addresses are then free.
pub async fn purge_idle_devices(pool: &Db, now: i64) -> Result<u64, sqlx::Error> {
    let mut removed = 0;
    for table in ["devices", "mesh_devices"] {
        // 0 is a row from an older version of this program.
        let sql = format!("DELETE FROM {table} WHERE last_seen > 0 AND last_seen < ?");
        let oldest = day(now) - DEVICE_IDLE_SECS;
        removed += pool.execute_count(&sql, &[Val::from(oldest)]).await?;
    }
    Ok(removed)
}

/// The start of the day. The database keeps only the day of the last use, not the time.
fn day(unix: i64) -> i64 {
    unix - unix.rem_euclid(DAY)
}

// GET /version — the API contract version + this build (unauthenticated). Lets clients and
// operators confirm compatibility and see exactly which control-plane build they reached.
async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        api: API_VERSION.to_string(),
        server: env!("CARGO_PKG_VERSION").to_string(),
        git_commit: env!("OXIDE_GIT_COMMIT").to_string(),
    })
}

// GET /metrics — Prometheus text format. Unauthenticated aggregate counts (no secrets);
// firewall/scrape it internally in production.
async fn metrics(State(state): State<AppState>) -> ApiResult<String> {
    render_metrics(&state.pool).await
}

/// Render the Prometheus metrics text from the database. Separated out so it's testable
/// without an HTTP round-trip.
pub async fn render_metrics(pool: &Db) -> ApiResult<String> {
    let accounts = pool
        .scalar_i64("SELECT COUNT(*) FROM accounts", &[])
        .await?;
    let servers = pool.scalar_i64("SELECT COUNT(*) FROM servers", &[]).await?;
    let devices = pool.scalar_i64("SELECT COUNT(*) FROM devices", &[]).await?;

    let mut out = String::new();
    let gauge = |out: &mut String, name: &str, help: &str, value: i64| {
        out.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}\n"
        ));
    };
    // A per-server labelled counter series: one HELP/TYPE header, then a line per server.
    let counter_series = |out: &mut String, name: &str, help: &str, rows: &[DbRow], col: &str| {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n"));
        for row in rows {
            let id = row.text("id");
            let v = row.int(col);
            out.push_str(&format!("{name}{{server=\"{id}\"}} {v}\n"));
        }
    };
    gauge(
        &mut out,
        "oxide_accounts_total",
        "Registered accounts.",
        accounts,
    );
    gauge(
        &mut out,
        "oxide_servers_total",
        "Registered servers.",
        servers,
    );
    gauge(
        &mut out,
        "oxide_devices_total",
        "Registered devices.",
        devices,
    );

    // Per-server load, capacity, health, bandwidth, and the columns needed for fleet
    // feature-adoption gauges — one query feeds all the per-server series below.
    let rows = pool
        .fetch_all(
            "SELECT id, active_peers, capacity, last_heartbeat, tx_bytes_total, rx_bytes_total, \
             daita_tx_real, daita_tx_cover, daita_rx_cover_dropped, decap_probes, \
             obfs_decode_failures, decoy_forwards, \
             transport, daita, obfuscation_key, pq_public_key FROM servers ORDER BY id",
            &[],
        )
        .await?;

    out.push_str("# HELP oxide_server_active_peers Live peers per server (last heartbeat).\n");
    out.push_str("# TYPE oxide_server_active_peers gauge\n");
    for row in &rows {
        let id = row.text("id");
        let ap = row.int("active_peers");
        out.push_str(&format!(
            "oxide_server_active_peers{{server=\"{id}\"}} {ap}\n"
        ));
    }
    out.push_str("# HELP oxide_server_capacity Soft capacity per server (0 = unlimited).\n");
    out.push_str("# TYPE oxide_server_capacity gauge\n");
    for row in &rows {
        let id = row.text("id");
        let cap = row.int("capacity");
        out.push_str(&format!("oxide_server_capacity{{server=\"{id}\"}} {cap}\n"));
    }

    // Per-server health: 1 if the server has heartbeated recently (or never — it may not run
    // the loop), else 0. Same staleness rule as server selection.
    out.push_str(
        "# HELP oxide_server_up 1 if the server heartbeated within the freshness window.\n",
    );
    out.push_str("# TYPE oxide_server_up gauge\n");
    let now = db::now_unix();
    for row in &rows {
        let id = row.text("id");
        let up = match row.opt_int("last_heartbeat") {
            None => 1,
            Some(t) => (now - t <= SERVER_STALE_SECS) as i64,
        };
        out.push_str(&format!("oxide_server_up{{server=\"{id}\"}} {up}\n"));
    }

    // Per-server cumulative bandwidth (monotonic totals folded from heartbeats).
    counter_series(
        &mut out,
        "oxide_server_tx_bytes_total",
        "Cumulative bytes sent through the server tunnel.",
        &rows,
        "tx_bytes_total",
    );
    counter_series(
        &mut out,
        "oxide_server_rx_bytes_total",
        "Cumulative bytes received through the server tunnel.",
        &rows,
        "rx_bytes_total",
    );

    // Runtime privacy-defense counters (that the defenses are actually firing). Cover *sent*
    // is client-only, so a server reports 0 there; rx-cover-dropped shows the cover it absorbed.
    counter_series(
        &mut out,
        "oxide_server_daita_tx_real_total",
        "DAITA real cells framed and sent by the server.",
        &rows,
        "daita_tx_real",
    );
    counter_series(
        &mut out,
        "oxide_server_daita_rx_cover_dropped_total",
        "Inbound DAITA cover cells dropped before boringtun.",
        &rows,
        "daita_rx_cover_dropped",
    );
    counter_series(
        &mut out,
        "oxide_server_decap_probes_total",
        "Inbound demux decapsulate probes (efficiency: ~1 per packet steady-state).",
        &rows,
        "decap_probes",
    );
    counter_series(
        &mut out,
        "oxide_server_obfs_decode_failures_total",
        "Undecodable inbound datagrams dropped by the stealth layer (scans/probes/junk).",
        &rows,
        "obfs_decode_failures",
    );
    counter_series(
        &mut out,
        "oxide_server_decoy_forwards_total",
        "Unauthenticated Initials spliced to the decoy backend (active-probe deflections).",
        &rows,
        "decoy_forwards",
    );

    // Fleet feature-adoption gauges (how many servers run each defense/transport). Same
    // predicates the admin overview uses; counted in Rust from the single query above.
    let stealth = rows
        .iter()
        .filter(|r| r.opt_text("obfuscation_key").is_some())
        .count() as i64;
    let quic = rows
        .iter()
        .filter(|r| r.opt_text("transport").as_deref() == Some("quic"))
        .count() as i64;
    let daita = rows.iter().filter(|r| r.int("daita") != 0).count() as i64;
    let pq = rows
        .iter()
        .filter(|r| r.opt_text("pq_public_key").is_some())
        .count() as i64;
    gauge(
        &mut out,
        "oxide_servers_stealth",
        "Servers running stealth (obfuscation).",
        stealth,
    );
    gauge(
        &mut out,
        "oxide_servers_quic",
        "Servers using the QUIC-mimicry transport.",
        quic,
    );
    gauge(
        &mut out,
        "oxide_servers_daita",
        "Servers running DAITA traffic-analysis defense.",
        daita,
    );
    gauge(
        &mut out,
        "oxide_servers_pq",
        "Servers advertising a post-quantum key.",
        pq,
    );

    Ok(out)
}

/// A random opaque token (server auth). base64 of 24 random bytes.
pub fn random_token() -> String {
    let mut bytes = [0u8; 24];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

/// Compare two tokens in a time that does not depend on their contents, so that the time of an
/// answer does not help to guess a token. The length is not a secret.
fn same_token(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.trim().to_string())
}

/// Require a valid, existing account number as bearer; return it.
async fn auth_account(state: &AppState, headers: &HeaderMap) -> ApiResult<String> {
    let token = bearer(headers).ok_or(AppError::Unauthorized)?;
    if !is_valid_account_number(&token) {
        return Err(AppError::Unauthorized);
    }
    let exists = state
        .pool
        .scalar_opt_string(
            "SELECT number FROM accounts WHERE number = ?",
            &[Val::from(token.as_str())],
        )
        .await?;
    exists.ok_or(AppError::Unauthorized)
}

// POST /v1/accounts
async fn create_account(State(state): State<AppState>) -> ApiResult<Json<CreateAccountResponse>> {
    // Collisions are astronomically unlikely; retry a few times to be safe.
    for _ in 0..5 {
        let number = generate_account_number();
        let res = state
            .pool
            .execute(
                "INSERT INTO accounts (number, created_at) VALUES (?, ?)",
                &[Val::from(number.as_str()), Val::from(db::now_unix())],
            )
            .await;
        match res {
            Ok(_) => {
                return Ok(Json(CreateAccountResponse {
                    account_number: number,
                }))
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(AppError::Internal(anyhow::anyhow!(
        "could not allocate a unique account number"
    )))
}

// GET /v1/servers
async fn list_servers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<ServerListResponse>> {
    let account = auth_account(&state, &headers).await?;
    let mut servers = load_servers(&state).await?;
    if let Some(device) = headers.get(DEVICE_HEADER).and_then(|v| v.to_str().ok()) {
        discount_device(&state, &account, device, &mut servers).await?;
    }
    Ok(Json(ServerListResponse { servers }))
}

/// Take the caller's own device out of the load of its server. The heartbeat gives only a count,
/// so a device that has no session makes its server look one peer lighter. Only a device of this
/// account counts.
async fn discount_device(
    state: &AppState,
    account: &str,
    device: &str,
    servers: &mut [ServerInfo],
) -> ApiResult<()> {
    let row = state
        .pool
        .fetch_optional(
            "SELECT server_id FROM devices WHERE account_number = ? AND public_key = ?",
            &[Val::from(account), Val::from(device)],
        )
        .await?;
    if let Some(row) = row {
        let id = row.text("server_id");
        for server in servers.iter_mut().filter(|s| s.id == id) {
            server.active_peers = server.active_peers.saturating_sub(1);
        }
    }
    Ok(())
}

// GET /v1/servers/best?country=..&city=..
// Picks the least-loaded healthy server, optionally filtered by location.
async fn best_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<ServerInfo>> {
    auth_account(&state, &headers).await?;
    let country = params.get("country");
    let city = params.get("city");

    let candidate = load_servers(&state)
        .await?
        .into_iter()
        .filter(|s| s.healthy)
        .filter(|s| country.is_none_or(|c| eq_ci(&s.country, c)))
        .filter(|s| city.is_none_or(|c| eq_ci(&s.city, c)))
        .min_by(ServerInfo::cmp_load);

    candidate
        .map(Json)
        .ok_or_else(|| AppError::NotFound("no server matches the requested criteria".into()))
}

fn eq_ci(field: &Option<String>, want: &str) -> bool {
    field
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case(want))
}

async fn load_servers(state: &AppState) -> ApiResult<Vec<ServerInfo>> {
    let sql = format!("SELECT {SERVER_COLUMNS} FROM servers ORDER BY id");
    let rows = state.pool.fetch_all(&sql, &[]).await?;
    // One bad row must not stop the clients of the other servers.
    let servers = rows
        .iter()
        .filter_map(|row| match server_info_from_row(row) {
            Ok(server) => Some(server),
            Err(e) => {
                tracing::warn!(server = %row.text("id"), error = ?e, "skipped a bad server row");
                None
            }
        });
    Ok(servers.collect())
}

fn server_info_from_row(row: &DbRow) -> ApiResult<ServerInfo> {
    let pk = row.text("public_key");
    let public_key = PublicKey::from_str(&pk)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("bad stored key: {e}")))?;
    let healthy = match row.opt_int("last_heartbeat") {
        // Never heartbeated → treat as healthy; otherwise apply the staleness window.
        None => true,
        Some(t) => db::now_unix() - t <= SERVER_STALE_SECS,
    };
    Ok(ServerInfo {
        id: row.text("id"),
        public_key,
        endpoint: row.text("endpoint"),
        country: row.opt_text("country"),
        city: row.opt_text("city"),
        active_peers: row.int("active_peers") as u32,
        capacity: row.int("capacity") as u32,
        healthy,
        pq_public_key: row.opt_text("pq_public_key"),
    })
}

// POST /v1/devices
async fn register_device(
    State(state): State<AppState>,
    Extension(client): Extension<ClientIp>,
    headers: HeaderMap,
    Json(req): Json<RegisterDeviceRequest>,
) -> ApiResult<Json<RegisterDeviceResponse>> {
    let account = auth_account(&state, &headers).await?;
    let resp = register_core(
        &state,
        client,
        &account,
        &req.public_key,
        &req.server_id,
        req.pq_ciphertext.as_deref(),
    )
    .await?;
    Ok(Json(resp))
}

// POST /v1/devices/multihop
// Register the device on the EXIT server, ensure a relay route on the ENTRY, and return
// a connection whose key/tunnel-IP are the exit's but whose endpoint is the entry relay.
async fn register_device_multihop(
    State(state): State<AppState>,
    Extension(client): Extension<ClientIp>,
    headers: HeaderMap,
    Json(req): Json<MultihopRegisterRequest>,
) -> ApiResult<Json<RegisterDeviceResponse>> {
    let account = auth_account(&state, &headers).await?;
    if req.entry_id == req.exit_id {
        return Err(AppError::BadRequest(
            "entry and exit must be different servers".into(),
        ));
    }

    // Look up the entry before registration: a bad entry id must not move the device.
    // The entry relays on the host of its own endpoint.
    let entry_endpoint = state
        .pool
        .scalar_opt_string(
            "SELECT endpoint FROM servers WHERE id = ?",
            &[Val::from(req.entry_id.as_str())],
        )
        .await?
        .ok_or_else(|| AppError::NotFound(format!("no such server: {}", req.entry_id)))?;

    // The tunnel terminates at the exit, so the device is a peer of the exit (and PQ,
    // if present, keys to the exit).
    let mut resp = register_core(
        &state,
        client,
        &account,
        &req.public_key,
        &req.exit_id,
        req.pq_ciphertext.as_deref(),
    )
    .await?;

    // Ensure a relay route entry->exit and learn its listen port.
    let listen_port = ensure_relay(&state, &req.entry_id, &req.exit_id).await?;

    // Point the client at the entry relay instead of the exit directly.
    resp.server.endpoint = with_port(&entry_endpoint, listen_port);
    Ok(Json(resp))
}

// POST /v1/devices/renew — the client still uses this device, so do not remove it as idle.
async fn renew_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RenewDeviceRequest>,
) -> ApiResult<StatusCode> {
    let account = auth_account(&state, &headers).await?;
    let today = day(db::now_unix());
    let mut renewed = 0;
    for table in ["devices", "mesh_devices"] {
        let sql =
            format!("UPDATE {table} SET last_seen = ? WHERE account_number = ? AND public_key = ?");
        let params = [
            Val::from(today),
            Val::from(account.as_str()),
            Val::from(req.public_key.to_base64()),
        ];
        renewed += state.pool.execute_count(&sql, &params).await?;
    }
    if renewed == 0 {
        return Err(AppError::NotFound("no such device".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

// POST /v1/devices/remove — remove one device of the account, or all of them. A POST, because
// some proxies drop the body of a DELETE.
async fn remove_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RemoveDevicesRequest>,
) -> ApiResult<Json<RemoveDevicesResponse>> {
    let account = auth_account(&state, &headers).await?;
    let mut removed = 0;
    for table in ["devices", "mesh_devices"] {
        let mut sql = format!("DELETE FROM {table} WHERE account_number = ?");
        let mut params = vec![Val::from(account.as_str())];
        if let Some(key) = &req.public_key {
            sql.push_str(" AND public_key = ?");
            params.push(Val::from(key.to_base64()));
        }
        removed += state.pool.execute_count(&sql, &params).await?;
    }
    Ok(Json(RemoveDevicesResponse { removed }))
}

/// The error for an account that has its maximum number of devices.
fn too_many_devices(max: u32) -> AppError {
    AppError::Conflict(format!(
        "this account has its maximum of {max} devices; remove the old ones with \
         `oxide-client remove-devices`"
    ))
}

/// Core device registration on `server_id`: allocates a tunnel IP and returns the connection
/// details (with the server's own endpoint). A device key is on one server at a time. The call
/// is idempotent on the same server, and it moves the device when `server_id` is different.
async fn register_core(
    state: &AppState,
    client: ClientIp,
    account: &str,
    public_key: &PublicKey,
    server_id: &str,
    pq_ciphertext: Option<&str>,
) -> ApiResult<RegisterDeviceResponse> {
    let server = state
        .pool
        .fetch_optional(
            "SELECT public_key, endpoint, tunnel_cidr, tunnel_ip, dns, obfuscation_key,
                    transport, daita
             FROM servers WHERE id = ?",
            &[Val::from(server_id)],
        )
        .await?
        .ok_or_else(|| AppError::NotFound(format!("no such server: {server_id}")))?;

    let server_pk = server.text("public_key");
    let server_endpoint = server.text("endpoint");
    let tunnel_cidr = server.text("tunnel_cidr");
    let server_tunnel_ip = server.text("tunnel_ip");
    let server_dns = server.opt_text("dns");
    let server_obfs = server.opt_text("obfuscation_key");
    let server_transport = server.opt_text("transport");
    let server_daita = server.int("daita") != 0;
    let cidr: IpNet = tunnel_cidr
        .parse()
        .map_err(|_| AppError::Internal(anyhow::anyhow!("bad stored cidr")))?;

    let device_pk = public_key.to_base64();
    let server_ip: IpAddr = server_tunnel_ip
        .parse()
        .map_err(|_| AppError::Internal(anyhow::anyhow!("bad stored server ip")))?;

    // Concurrency-safe allocation with NO cross-node lock: re-check idempotency, allocate
    // the lowest free host, and try to insert. A UNIQUE(server_id, tunnel_ip) (and the
    // UNIQUE public_key) turn a race into a violation, which we retry — the loser re-reads
    // and either returns the winner's row (same device) or allocates the next free IP. This
    // is what lets multiple API nodes share one database.
    let mut counted = false;
    for _ in 0..ALLOC_RETRIES {
        // This key already has a row: re-register on the same server, or move to this one.
        if let Some(existing) = state
            .pool
            .fetch_optional(
                "SELECT account_number, tunnel_ip, server_id FROM devices WHERE public_key = ?",
                &[Val::from(device_pk.as_str())],
            )
            .await?
        {
            let owner = existing.text("account_number");
            if owner != account {
                return Err(AppError::Conflict("device key already registered".into()));
            }
            let current_server = existing.text("server_id");
            if current_server != server_id {
                // The device changes servers (failover, a manual change, or single-hop to
                // multihop). One key has one row, so move the row: the new server learns the
                // peer on its next poll and the old server drops it. `server_id = ?` in the
                // WHERE clause makes a concurrent move lose cleanly. The loop then reads the
                // row again and returns the address that is really stored.
                let used = used_ips(&state.pool, server_id).await?;
                let assigned = ip_alloc::allocate(cidr, server_ip, &used)
                    .ok_or_else(|| AppError::Conflict("server subnet exhausted".into()))?;
                match state
                    .pool
                    .execute(
                        "UPDATE devices SET server_id = ?, tunnel_ip = ?, pq_ciphertext = ?
                         WHERE public_key = ? AND server_id = ?",
                        &[
                            Val::from(server_id),
                            Val::from(assigned.to_string()),
                            Val::from(pq_ciphertext),
                            Val::from(device_pk.as_str()),
                            Val::from(current_server),
                        ],
                    )
                    .await
                {
                    Ok(()) => continue,
                    Err(e) if db::is_unique_violation(&e) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            // Refresh the stored PQ ciphertext on re-registration. This is what lets a client
            // **rotate its post-quantum PSK** (4B continuous rekey): it re-encapsulates to the
            // server's PQ key and re-registers with the same device key but a fresh ciphertext;
            // the server picks it up on its next peer-list poll and rotates the peer's PSK.
            state
                .pool
                .execute(
                    "UPDATE devices SET pq_ciphertext = ?, last_seen = ? WHERE public_key = ?",
                    &[
                        Val::from(pq_ciphertext),
                        Val::from(day(db::now_unix())),
                        Val::from(device_pk.as_str()),
                    ],
                )
                .await?;
            return response_for(
                existing.text("tunnel_ip"),
                cidr,
                server_pk,
                server_endpoint,
                server_tunnel_ip,
                server_dns,
                server_obfs,
                server_transport,
                server_daita,
            );
        }

        if !std::mem::replace(&mut counted, true) {
            allow_new_device(state, client)?;
        }
        let used = used_ips(&state.pool, server_id).await?;
        let assigned = ip_alloc::allocate(cidr, server_ip, &used)
            .ok_or_else(|| AppError::Conflict("server subnet exhausted".into()))?;

        // The count is in the INSERT, so SQLite cannot exceed the limit. On Postgres, requests at
        // the same time can exceed it by the number of database connections.
        match state
            .pool
            .execute_count(
                "INSERT INTO devices
                    (account_number, public_key, server_id, tunnel_ip, pq_ciphertext, created_at,
                     last_seen)
                 SELECT ?, ?, ?, ?, ?, ?, ?
                 WHERE (SELECT COUNT(*) FROM devices WHERE account_number = ?) < ?",
                &[
                    Val::from(account),
                    Val::from(device_pk.as_str()),
                    Val::from(server_id),
                    Val::from(assigned.to_string()),
                    Val::from(pq_ciphertext),
                    Val::from(db::now_unix()),
                    Val::from(day(db::now_unix())),
                    Val::from(account),
                    Val::from(i64::from(state.limits.devices)),
                ],
            )
            .await
        {
            Ok(0) => return Err(too_many_devices(state.limits.devices)),
            Ok(_) => {
                return response_for(
                    assigned.to_string(),
                    cidr,
                    server_pk,
                    server_endpoint,
                    server_tunnel_ip,
                    server_dns,
                    server_obfs,
                    server_transport,
                    server_daita,
                );
            }
            // Lost the race (this IP or this pubkey was just taken): loop to re-check/re-pick.
            Err(e) if db::is_unique_violation(&e) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(AppError::Conflict(
        "could not allocate a tunnel IP under contention".into(),
    ))
}

/// Base UDP port for relay listeners on an entry server.
const RELAY_PORT_BASE: i64 = 51900;

/// How many times an allocator retries when a concurrent writer wins the race for its row
/// (a fresh candidate is computed each attempt). Comfortably above realistic contention.
const ALLOC_RETRIES: usize = 16;

/// How long a server's previous auth token keeps working after a rotation (grace window),
/// so the server can pick up the new token without its control-plane session dropping.
const TOKEN_ROTATION_GRACE_SECS: i64 = 3600;

/// The mesh overlay subnet (Tailscale-style CGNAT space). Devices get a stable `/32` here.
const MESH_CIDR: &str = "100.64.0.0/16";

// POST /v1/mesh/register — join the account's private mesh, get a mesh IP + the peer list.
async fn mesh_register(
    State(state): State<AppState>,
    Extension(client): Extension<ClientIp>,
    headers: HeaderMap,
    Json(req): Json<MeshRegisterRequest>,
) -> ApiResult<Json<MeshRegisterResponse>> {
    let account = auth_account(&state, &headers).await?;
    let device_pk = req.public_key.to_base64();
    let cidr: IpNet = MESH_CIDR.parse().unwrap();

    // Same lock-free, retry-on-conflict allocation as device registration (mesh_ip and
    // public_key are UNIQUE), so multiple API nodes can register mesh devices concurrently.
    let mut counted = false;
    let mesh_ip = 'alloc: loop {
        if let Some(row) = state
            .pool
            .fetch_optional(
                "SELECT account_number, mesh_ip FROM mesh_devices WHERE public_key = ?",
                &[Val::from(device_pk.as_str())],
            )
            .await?
        {
            let owner = row.text("account_number");
            if owner != account {
                return Err(AppError::Conflict("device already in another mesh".into()));
            }
            // Refresh the reachable endpoint.
            state
                .pool
                .execute(
                    "UPDATE mesh_devices SET endpoint = ?, last_seen = ? WHERE public_key = ?",
                    &[
                        Val::from(req.endpoint.as_str()),
                        Val::from(day(db::now_unix())),
                        Val::from(device_pk.as_str()),
                    ],
                )
                .await?;
            break 'alloc row.text("mesh_ip");
        }

        if !std::mem::replace(&mut counted, true) {
            allow_new_device(&state, client)?;
        }
        let used = mesh_used_ips(&state.pool).await?;
        let assigned = ip_alloc::allocate(cidr, cidr.network(), &used)
            .ok_or_else(|| AppError::Conflict("mesh subnet exhausted".into()))?;
        match state
            .pool
            .execute_count(
                "INSERT INTO mesh_devices
                    (account_number, public_key, mesh_ip, endpoint, created_at, last_seen)
                 SELECT ?, ?, ?, ?, ?, ?
                 WHERE (SELECT COUNT(*) FROM mesh_devices WHERE account_number = ?) < ?",
                &[
                    Val::from(account.as_str()),
                    Val::from(device_pk.as_str()),
                    Val::from(assigned.to_string()),
                    Val::from(req.endpoint.as_str()),
                    Val::from(db::now_unix()),
                    Val::from(day(db::now_unix())),
                    Val::from(account.as_str()),
                    Val::from(i64::from(state.limits.mesh_devices)),
                ],
            )
            .await
        {
            Ok(0) => return Err(too_many_devices(state.limits.mesh_devices)),
            Ok(_) => break 'alloc assigned.to_string(),
            Err(e) if db::is_unique_violation(&e) => continue 'alloc,
            Err(e) => return Err(e.into()),
        }
    };

    Ok(Json(MeshRegisterResponse {
        mesh_ip: format!("{}/{}", mesh_ip, cidr.prefix_len()),
        peers: mesh_peers(&state.pool, &account).await?,
    }))
}

// GET /v1/mesh — the account's mesh peer list (poll for changes).
async fn mesh_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<MeshListResponse>> {
    let account = auth_account(&state, &headers).await?;
    Ok(Json(MeshListResponse {
        peers: mesh_peers(&state.pool, &account).await?,
    }))
}

async fn mesh_used_ips(pool: &Db) -> ApiResult<HashSet<IpAddr>> {
    let rows = pool
        .fetch_all("SELECT mesh_ip FROM mesh_devices", &[])
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| r.text("mesh_ip").parse().ok())
        .collect())
}

/// All devices in an account's mesh. The client filters out its own key.
async fn mesh_peers(pool: &Db, account: &str) -> ApiResult<Vec<MeshPeer>> {
    let rows = pool
        .fetch_all(
            "SELECT public_key, mesh_ip, endpoint FROM mesh_devices WHERE account_number = ?",
            &[Val::from(account)],
        )
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let pk = row.text("public_key");
            Some(MeshPeer {
                public_key: PublicKey::from_str(&pk).ok()?,
                mesh_ip: row.text("mesh_ip"),
                endpoint: row.text("endpoint"),
            })
        })
        .collect())
}

/// Ensure a relay route entry->exit exists; return its listen port. Allocates the next
/// free port on the entry if the route is new.
async fn ensure_relay(state: &AppState, entry_id: &str, exit_id: &str) -> ApiResult<u16> {
    // Lock-free with retry: UNIQUE(entry_id, exit_id) makes a duplicate route idempotent, and
    // UNIQUE(entry_id, listen_port) prevents two concurrent routes grabbing the same port —
    // a violation just means re-read (existing route) or re-pick the next free port.
    for _ in 0..ALLOC_RETRIES {
        if let Some(port) = state
            .pool
            .scalar_opt_i64(
                "SELECT listen_port FROM relays WHERE entry_id = ? AND exit_id = ?",
                &[Val::from(entry_id), Val::from(exit_id)],
            )
            .await?
        {
            return Ok(port as u16);
        }

        let max = state
            .pool
            .scalar_nullable_i64(
                "SELECT MAX(listen_port) FROM relays WHERE entry_id = ?",
                &[Val::from(entry_id)],
            )
            .await?;
        let port = max.map(|m| m + 1).unwrap_or(RELAY_PORT_BASE);

        match state
            .pool
            .execute(
                "INSERT INTO relays (entry_id, exit_id, listen_port, created_at) VALUES (?, ?, ?, ?)",
                &[
                    Val::from(entry_id),
                    Val::from(exit_id),
                    Val::from(port),
                    Val::from(db::now_unix()),
                ],
            )
            .await
        {
            Ok(()) => return Ok(port as u16),
            Err(e) if db::is_unique_violation(&e) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(AppError::Conflict(
        "could not allocate a relay port under contention".into(),
    ))
}

/// The same host as `endpoint`, with a different port. An IPv6 host keeps its brackets.
fn with_port(endpoint: &str, port: u16) -> String {
    let host = match endpoint.rsplit_once(':') {
        // The colon is inside the brackets if there is no port.
        Some((host, last)) if !last.ends_with(']') => host,
        _ => endpoint,
    };
    format!("{host}:{port}")
}

/// Require the correct server auth token for `server_id` — the current token, or the
/// previous one while it's still within its rotation grace window (so a token rotation
/// doesn't drop a server that hasn't picked up the new token yet).
async fn auth_server(state: &AppState, server_id: &str, headers: &HeaderMap) -> ApiResult<()> {
    let token = bearer(headers).ok_or(AppError::Unauthorized)?;
    let row = state
        .pool
        .fetch_optional(
            "SELECT auth_token, prev_auth_token, prev_token_expires_at FROM servers WHERE id = ?",
            &[Val::from(server_id)],
        )
        .await?
        .ok_or(AppError::Unauthorized)?;

    if same_token(&row.text("auth_token"), &token) {
        return Ok(());
    }
    // Accept the previous token only until its grace expiry.
    let prev_ok = row
        .opt_text("prev_auth_token")
        .is_some_and(|prev| same_token(&prev, &token))
        && row
            .opt_int("prev_token_expires_at")
            .is_some_and(|exp| db::now_unix() < exp);
    if prev_ok {
        Ok(())
    } else {
        Err(AppError::Unauthorized)
    }
}

// GET /v1/internal/servers/:id/peers  (server-authenticated)
async fn list_peers(
    State(state): State<AppState>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<PeerListResponse>> {
    auth_server(&state, &server_id, &headers).await?;

    let rows = state
        .pool
        .fetch_all(
            "SELECT public_key, tunnel_ip, pq_ciphertext FROM devices WHERE server_id = ?",
            &[Val::from(server_id.as_str())],
        )
        .await?;
    let peers = rows
        .into_iter()
        .filter_map(|row| {
            let ip = row.text("tunnel_ip");
            Some(PeerEntry {
                public_key: PublicKey::from_str(&row.text("public_key")).ok()?,
                allowed_ips: vec![format!("{ip}/32")],
                pq_ciphertext: row.opt_text("pq_ciphertext"),
            })
        })
        .collect();
    Ok(Json(PeerListResponse { peers }))
}

// GET /v1/internal/servers/:id/relays  (server-authenticated: the entry server)
async fn list_relays(
    State(state): State<AppState>,
    Path(entry_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<RelayListResponse>> {
    auth_server(&state, &entry_id, &headers).await?;
    let rows = state
        .pool
        .fetch_all(
            "SELECT r.listen_port AS listen_port, s.endpoint AS exit_endpoint
             FROM relays r JOIN servers s ON s.id = r.exit_id
             WHERE r.entry_id = ?",
            &[Val::from(entry_id.as_str())],
        )
        .await?;
    let relays = rows
        .iter()
        .map(|row| RelayEntry {
            listen_port: row.int("listen_port") as u16,
            exit_endpoint: row.text("exit_endpoint"),
        })
        .collect();
    Ok(Json(RelayListResponse { relays }))
}

/// Fold a fresh cumulative counter reading into a monotonic total. `reported` is the server's
/// counter since *its* process start, so normally it only grows and the delta is
/// `reported - last`. If it went *down*, the server restarted (counter reset to 0), so the
/// whole current reading is new. Returns `(new_total, new_last)`. Pure so it's unit-tested.
fn accumulate_bytes(total: i64, last: i64, reported: i64) -> (i64, i64) {
    let delta = if reported >= last {
        reported - last
    } else {
        reported
    };
    (total.saturating_add(delta), reported)
}

// POST /v1/internal/servers/:id/heartbeat  (server-authenticated)
async fn server_heartbeat(
    State(state): State<AppState>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
    Json(hb): Json<HeartbeatRequest>,
) -> ApiResult<StatusCode> {
    auth_server(&state, &server_id, &headers).await?;

    // Read the last cumulative readings, fold in this heartbeat's delta (reset-safe), and
    // write back the new monotonic totals. One server process owns its row, so read-then-write
    // isn't racy here. Byte counts never approach i64::MAX, so the u64→i64 cast is lossless.
    let row = state
        .pool
        .fetch_optional(
            "SELECT tx_bytes_total, rx_bytes_total, last_tx_bytes, last_rx_bytes
             FROM servers WHERE id = ?",
            &[Val::from(server_id.as_str())],
        )
        .await?;
    let (tx_total, rx_total, tx_last, rx_last) = match &row {
        Some(r) => (
            r.int("tx_bytes_total"),
            r.int("rx_bytes_total"),
            r.int("last_tx_bytes"),
            r.int("last_rx_bytes"),
        ),
        None => (0, 0, 0, 0),
    };
    let (new_tx_total, new_tx_last) = accumulate_bytes(tx_total, tx_last, hb.tx_bytes as i64);
    let (new_rx_total, new_rx_last) = accumulate_bytes(rx_total, rx_last, hb.rx_bytes as i64);

    // DAITA/demux counters are stored as the raw latest cumulative reading (Prometheus counters
    // are expected to reset on server restart; rate()/increase() handle it). No reset-safe fold.
    state
        .pool
        .execute(
            "UPDATE servers SET active_peers = ?, last_heartbeat = ?,
                 tx_bytes_total = ?, rx_bytes_total = ?, last_tx_bytes = ?, last_rx_bytes = ?,
                 daita_tx_real = ?, daita_tx_cover = ?, daita_rx_cover_dropped = ?, decap_probes = ?,
                 obfs_decode_failures = ?, decoy_forwards = ?
             WHERE id = ?",
            &[
                Val::from(hb.active_peers as i64),
                Val::from(db::now_unix()),
                Val::from(new_tx_total),
                Val::from(new_rx_total),
                Val::from(new_tx_last),
                Val::from(new_rx_last),
                Val::from(hb.daita_tx_real as i64),
                Val::from(hb.daita_tx_cover as i64),
                Val::from(hb.daita_rx_cover_dropped as i64),
                Val::from(hb.decap_probes as i64),
                Val::from(hb.obfs_decode_failures as i64),
                Val::from(hb.decoy_forwards as i64),
                Val::from(server_id.as_str()),
            ],
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn used_ips(pool: &Db, server_id: &str) -> ApiResult<HashSet<IpAddr>> {
    let rows = pool
        .fetch_all(
            "SELECT tunnel_ip FROM devices WHERE server_id = ?",
            &[Val::from(server_id)],
        )
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| r.text("tunnel_ip").parse().ok())
        .collect())
}

#[allow(clippy::too_many_arguments)]
fn response_for(
    assigned_ip: String,
    cidr: IpNet,
    server_pk: String,
    server_endpoint: String,
    server_tunnel_ip: String,
    dns: Option<String>,
    obfuscation_key: Option<String>,
    transport: Option<String>,
    daita: bool,
) -> ApiResult<RegisterDeviceResponse> {
    let public_key = PublicKey::from_str(&server_pk)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("bad stored key: {e}")))?;
    Ok(RegisterDeviceResponse {
        assigned_ip: format!("{}/{}", assigned_ip, cidr.prefix_len()),
        server: ServerConnection {
            public_key,
            endpoint: server_endpoint,
            tunnel_ip: server_tunnel_ip,
        },
        dns,
        obfuscation_key,
        transport,
        daita,
    })
}

/// Server metadata for registration.
pub struct NewServer<'a> {
    pub id: &'a str,
    pub public_key: &'a str,
    pub endpoint: &'a str,
    pub cidr: IpNet,
    pub country: Option<&'a str>,
    pub city: Option<&'a str>,
    pub capacity: u32,
    /// DNS server handed to clients for leak protection (e.g. the server's tunnel IP).
    pub dns: Option<&'a str>,
    /// Stealth-mode obfuscation key (base64) this server expects; handed to clients.
    pub obfuscation_key: Option<&'a str>,
    /// Post-quantum public (ML-KEM) key (base64) this server runs; handed to clients.
    pub pq_public_key: Option<&'a str>,
    /// Wire transport this server expects (`plain`|`obfs`|`quic`|`mimic`); handed to clients.
    pub transport: Option<&'a str>,
    /// Whether this server runs DAITA; handed to clients so they shape to match.
    pub daita: bool,
}

/// Require the configured admin bearer token. 403 if the admin API is disabled (no token
/// configured) or the token is missing/wrong — so the endpoint is invisible without the secret.
fn auth_admin(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    let expected = state.admin_token.as_ref().ok_or(AppError::Forbidden)?;
    match bearer(headers) {
        Some(t) if same_token(&t, expected) => Ok(()),
        _ => Err(AppError::Forbidden),
    }
}

// POST /v1/admin/servers — register a server node remotely (admin-authenticated). Lets
// provisioning stand a server up in one command instead of running `add-server` on the host.
async fn admin_add_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminAddServerRequest>,
) -> ApiResult<Json<AdminAddServerResponse>> {
    auth_admin(&state, &headers)?;
    let cidr: IpNet = req
        .cidr
        .parse()
        .map_err(|_| AppError::BadRequest(format!("invalid cidr: {}", req.cidr)))?;
    let server = NewServer {
        id: &req.id,
        public_key: &req.public_key,
        endpoint: &req.endpoint,
        cidr,
        country: req.country.as_deref(),
        city: req.city.as_deref(),
        capacity: req.capacity,
        dns: req.dns.as_deref(),
        obfuscation_key: req.obfuscation_key.as_deref(),
        pq_public_key: req.pq_public_key.as_deref(),
        transport: req.transport.as_deref(),
        daita: req.daita,
    };
    server.validate().map_err(AppError::BadRequest)?;
    let token = add_server(&state.pool, server)
        .await
        .map_err(AppError::Internal)?;
    Ok(Json(AdminAddServerResponse { auth_token: token }))
}

// POST /v1/admin/servers/:id/rotate-token — issue a fresh server token; the current token
// becomes the "previous" one and keeps working for the grace window, so the server picks up
// the new token (config update + reload) without its control-plane session dropping.
async fn admin_rotate_token(
    State(state): State<AppState>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<RotateTokenResponse>> {
    auth_admin(&state, &headers)?;
    match rotate_server_token(&state.pool, &server_id)
        .await
        .map_err(AppError::Internal)?
    {
        Some((auth_token, previous_valid_secs)) => Ok(Json(RotateTokenResponse {
            auth_token,
            previous_valid_secs,
        })),
        None => Err(AppError::NotFound(format!("no such server: {server_id}"))),
    }
}

// GET /v1/admin/servers — the full fleet with operational detail (admin-authenticated).
async fn admin_list_servers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<AdminServersResponse>> {
    auth_admin(&state, &headers)?;
    Ok(Json(AdminServersResponse {
        servers: load_admin_servers(&state.pool).await?,
    }))
}

// GET /v1/admin/overview — fleet-wide aggregates for the admin dashboard (admin-authenticated).
async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<AdminOverview>> {
    auth_admin(&state, &headers)?;
    let accounts = state
        .pool
        .scalar_i64("SELECT COUNT(*) FROM accounts", &[])
        .await? as u64;
    let devices = state
        .pool
        .scalar_i64("SELECT COUNT(*) FROM devices", &[])
        .await? as u64;

    // Aggregate the per-server view in Rust so the health/feature logic lives in one place.
    let servers = load_admin_servers(&state.pool).await?;
    let mut o = AdminOverview {
        accounts,
        servers: servers.len() as u64,
        devices,
        healthy_servers: 0,
        active_peers: 0,
        tx_bytes_total: 0,
        rx_bytes_total: 0,
        stealth_servers: 0,
        quic_servers: 0,
        daita_servers: 0,
        pq_servers: 0,
    };
    for s in &servers {
        o.healthy_servers += s.healthy as u64;
        o.active_peers += s.active_peers as u64;
        o.tx_bytes_total += s.tx_bytes_total;
        o.rx_bytes_total += s.rx_bytes_total;
        o.stealth_servers += s.stealth as u64;
        o.quic_servers += (s.transport.as_deref() == Some("quic")) as u64;
        o.daita_servers += s.daita as u64;
        o.pq_servers += s.post_quantum as u64;
    }
    Ok(Json(o))
}

/// Load every server as an [`AdminServerInfo`] (operator view).
async fn load_admin_servers(pool: &Db) -> ApiResult<Vec<AdminServerInfo>> {
    let sql = format!("SELECT {ADMIN_SERVER_COLUMNS} FROM servers ORDER BY id");
    let rows = pool.fetch_all(&sql, &[]).await?;
    Ok(rows.iter().map(admin_server_info_from_row).collect())
}

fn admin_server_info_from_row(row: &DbRow) -> AdminServerInfo {
    let (healthy, last_heartbeat_secs) = match row.opt_int("last_heartbeat") {
        None => (true, None),
        Some(t) => {
            let age = db::now_unix() - t;
            (age <= SERVER_STALE_SECS, Some(age))
        }
    };
    AdminServerInfo {
        id: row.text("id"),
        endpoint: row.text("endpoint"),
        country: row.opt_text("country"),
        city: row.opt_text("city"),
        capacity: row.int("capacity") as u32,
        active_peers: row.int("active_peers") as u32,
        healthy,
        transport: row.opt_text("transport"),
        daita: row.int("daita") != 0,
        post_quantum: row.opt_text("pq_public_key").is_some(),
        stealth: row.opt_text("obfuscation_key").is_some(),
        tx_bytes_total: row.int("tx_bytes_total").max(0) as u64,
        rx_bytes_total: row.int("rx_bytes_total").max(0) as u64,
        daita_tx_real: row.int("daita_tx_real").max(0) as u64,
        daita_tx_cover: row.int("daita_tx_cover").max(0) as u64,
        daita_rx_cover_dropped: row.int("daita_rx_cover_dropped").max(0) as u64,
        decap_probes: row.int("decap_probes").max(0) as u64,
        obfs_decode_failures: row.int("obfs_decode_failures").max(0) as u64,
        decoy_forwards: row.int("decoy_forwards").max(0) as u64,
        last_heartbeat_secs,
        created_at: row.int("created_at"),
    }
}

/// Rotate a server's auth token in the DB: the current token becomes the previous one (valid
/// for the grace window) and a fresh token is issued. Returns `(new_token, grace_secs)`, or
/// `None` if the server doesn't exist. Shared by the admin endpoint and the `rotate-token` CLI.
pub async fn rotate_server_token(
    pool: &Db,
    server_id: &str,
) -> anyhow::Result<Option<(String, i64)>> {
    if pool
        .scalar_opt_string(
            "SELECT id FROM servers WHERE id = ?",
            &[Val::from(server_id)],
        )
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let new_token = random_token();
    pool.execute(
        "UPDATE servers
         SET prev_auth_token = auth_token, prev_token_expires_at = ?, auth_token = ?
         WHERE id = ?",
        &[
            Val::from(db::now_unix() + TOKEN_ROTATION_GRACE_SECS),
            Val::from(new_token.as_str()),
            Val::from(server_id),
        ],
    )
    .await?;
    Ok(Some((new_token, TOKEN_ROTATION_GRACE_SECS)))
}

/// What an operator must know about a server that gives no DNS address to its clients.
pub fn no_dns_warning(tunnel_ip: &str) -> String {
    format!(
        "no DNS address: the clients will use {tunnel_ip}. Run a DNS resolver on that address, or \
         they cannot resolve names"
    )
}

/// Examine the servers in the database. An older version accepted values that a client cannot
/// use. Returns `(server id, problem)` pairs.
pub async fn check_servers(pool: &Db) -> ApiResult<Vec<(String, String)>> {
    let rows = pool
        .fetch_all("SELECT * FROM servers ORDER BY id", &[])
        .await?;
    let mut warnings = Vec::new();
    for row in &rows {
        let (id, cidr) = (row.text("id"), row.text("tunnel_cidr"));
        let problem = match cidr.parse() {
            Err(_) => Err(format!("bad subnet {cidr}")),
            Ok(cidr) => NewServer {
                id: &id,
                public_key: &row.text("public_key"),
                endpoint: &row.text("endpoint"),
                cidr,
                country: row.opt_text("country").as_deref(),
                city: row.opt_text("city").as_deref(),
                capacity: 0,
                dns: row.opt_text("dns").as_deref(),
                obfuscation_key: row.opt_text("obfuscation_key").as_deref(),
                pq_public_key: row.opt_text("pq_public_key").as_deref(),
                transport: row.opt_text("transport").as_deref(),
                daita: row.int("daita") != 0,
            }
            .validate(),
        };
        if let Err(e) = problem {
            warnings.push((id, format!("clients cannot use this server: {e}")));
        } else if row.opt_text("dns").is_none() {
            warnings.push((id, no_dns_warning(&row.text("tunnel_ip"))));
        }
    }
    Ok(warnings)
}

/// The size of an ML-KEM-768 public key.
const PQ_PUBLIC_KEY_LEN: usize = 1184;

impl NewServer<'_> {
    /// Find errors before the row is in the database: each client gets these values, and they are
    /// also in the metrics.
    pub fn validate(&self) -> Result<(), String> {
        let id_ok = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
        if self.id.is_empty() || self.id.len() > 64 || !self.id.chars().all(id_ok) {
            return Err("the id must have 1 to 64 characters from A-Z a-z 0-9 . _ -".into());
        }
        PublicKey::from_str(self.public_key).map_err(|e| format!("bad public key: {e}"))?;
        match self.endpoint.parse::<SocketAddr>() {
            Ok(a) if a.port() != 0 && !a.ip().is_unspecified() => {}
            _ => {
                return Err(format!(
                    "bad endpoint {}: want IP:port, or [IPv6]:port. A name does not work",
                    self.endpoint
                ))
            }
        }
        if !self.cidr.addr().is_ipv4() || self.cidr.prefix_len() > 30 {
            return Err("the subnet must be IPv4 with a prefix of /30 or shorter".into());
        }
        for place in [self.country, self.city].into_iter().flatten() {
            if place.len() > 64 || place.chars().any(char::is_control) {
                return Err("bad country or city".into());
            }
        }
        if let Some(dns) = self.dns {
            let dns: IpAddr = dns
                .parse()
                .map_err(|_| format!("bad dns {dns}: want an IP address"))?;
            // The route to the endpoint goes around the tunnel, and so do these queries.
            if self
                .endpoint
                .parse()
                .is_ok_and(|e: SocketAddr| e.ip() == dns)
            {
                return Err(format!(
                    "the dns {dns} is the endpoint; use the tunnel address of the server"
                ));
            }
        }
        if let Some(key) = self.obfuscation_key {
            SecretKey::from_str(key).map_err(|e| format!("bad obfuscation key: {e}"))?;
        }
        if let Some(key) = self.pq_public_key {
            let len = B64.decode(key).map_err(|_| "bad post-quantum key")?.len();
            if len != PQ_PUBLIC_KEY_LEN {
                return Err(format!(
                    "the post-quantum key has {len} bytes, not {PQ_PUBLIC_KEY_LEN}"
                ));
            }
        }
        // A key with `plain`, or with no transport, means `obfs` (`InterfaceConfig::transport_kind`).
        let stealth = match self.transport {
            Some(name) => TransportKind::from_label(name)
                .ok_or_else(|| format!("unknown transport {name}"))?
                .is_stealth(),
            None => self.obfuscation_key.is_some(),
        };
        if stealth && self.obfuscation_key.is_none() {
            return Err("this transport needs an obfuscation key".into());
        }
        if self.daita && !stealth && self.obfuscation_key.is_none() {
            return Err("DAITA needs the transport obfs, quic or mimic".into());
        }
        Ok(())
    }
}

/// Insert a server row (used by the `add-server` CLI). Returns the generated auth token.
pub async fn add_server(pool: &Db, s: NewServer<'_>) -> anyhow::Result<String> {
    s.validate().map_err(anyhow::Error::msg)?;
    // The server takes the first usable host of its subnet as its own tunnel IP.
    let server_ip = s
        .cidr
        .hosts()
        .next()
        .ok_or_else(|| anyhow::anyhow!("cidr has no usable hosts"))?;
    let token = random_token();
    pool.execute(
        "INSERT INTO servers
            (id, public_key, endpoint, tunnel_cidr, tunnel_ip, auth_token, country, city,
             capacity, active_peers, last_heartbeat, dns, obfuscation_key, pq_public_key,
             transport, daita, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?, ?, ?)",
        &[
            Val::from(s.id),
            Val::from(s.public_key),
            Val::from(s.endpoint),
            Val::from(s.cidr.to_string()),
            Val::from(server_ip.to_string()),
            Val::from(token.as_str()),
            Val::from(s.country),
            Val::from(s.city),
            Val::from(s.capacity as i64),
            Val::from(s.dns),
            Val::from(s.obfuscation_key),
            Val::from(s.pq_public_key),
            Val::from(s.transport),
            Val::from(s.daita as i64),
            Val::from(db::now_unix()),
        ],
    )
    .await?;
    Ok(token)
}

#[cfg(test)]
mod with_port_tests {
    use super::with_port;

    #[test]
    fn replaces_the_port_and_keeps_the_brackets() {
        for (endpoint, expected) in [
            ("203.0.113.7:51820", "203.0.113.7:7"),
            ("[2001:db8::1]:51820", "[2001:db8::1]:7"),
            ("[fe80::1]:80", "[fe80::1]:7"),
            ("relay.example:51820", "relay.example:7"),
            // No port in the stored endpoint.
            ("relay.example", "relay.example:7"),
            ("[2001:db8::1]", "[2001:db8::1]:7"),
        ] {
            assert_eq!(with_port(endpoint, 7), expected);
        }
    }
}

#[cfg(test)]
mod accumulate_tests {
    use super::accumulate_bytes;

    #[test]
    fn first_report_counts_the_whole_reading() {
        // Fresh server: total 0, last 0, reports 1500 cumulative → +1500.
        assert_eq!(accumulate_bytes(0, 0, 1500), (1500, 1500));
    }

    #[test]
    fn growing_counter_adds_only_the_delta() {
        // Later heartbeat: total 1500, last 1500, now reports 4000 → +2500.
        assert_eq!(accumulate_bytes(1500, 1500, 4000), (4000, 4000));
    }

    #[test]
    fn counter_reset_after_restart_adds_the_new_reading() {
        // Server restarted: its counter fell (10_000 → 300). Add the whole 300, don't go
        // negative; the running total keeps climbing.
        assert_eq!(accumulate_bytes(50_000, 10_000, 300), (50_300, 300));
    }

    #[test]
    fn idempotent_repeat_report_adds_nothing() {
        // Same reading twice (e.g. a retried heartbeat) → no double count.
        assert_eq!(accumulate_bytes(4000, 4000, 4000), (4000, 4000));
    }
}
