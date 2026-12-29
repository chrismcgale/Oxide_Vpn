//! Oxide VPN client CLI.
//!
//! Thin command-line front-end over `oxide-client-core` (the shared tunnel logic, also
//! used by the privileged agent). Requires `CAP_NET_ADMIN` (run as root) for `up`/
//! `connect`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{info, warn};

use oxide_client_core::{
    keep_registered, recover_from_crash, release_kill_switch, resolve_mesh, run_supervised,
    run_tunnel, ConnEvent, ConnectRequest, MeshRequest, ReconnectPolicy, RENEW_INTERVAL,
};
use oxide_common::{keys, Config, InterfaceConfig, SecretKey};
use oxide_control_client::ControlClient;
use oxide_net::shutdown_signal;
use oxide_wg_core::PeerParams;

#[derive(Parser)]
#[command(name = "oxide-client", about = "Oxide VPN client")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Connect using a static config file.
    Up {
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
        /// Block all non-tunnel traffic. The block stays if the tunnel or this program fails;
        /// Ctrl-C (or SIGTERM) removes it, and so does `oxide-client unblock`.
        #[arg(long)]
        kill_switch: bool,
    },
    /// Register with the control plane and connect.
    Connect {
        #[arg(long)]
        control_plane: String,
        #[arg(long)]
        account: String,
        /// Explicit server id (single-hop). Omit to auto-select the least-loaded.
        #[arg(long)]
        server: Option<String>,
        /// Exit server id for MULTIHOP (traffic tunnels to it through an entry relay).
        #[arg(long)]
        exit: Option<String>,
        /// Entry server id for multihop (defaults to an auto-selected server != exit).
        #[arg(long)]
        entry: Option<String>,
        /// Country of the server, or of the entry if there is an --exit.
        #[arg(long)]
        country: Option<String>,
        /// City of the server, or of the entry if there is an --exit.
        #[arg(long)]
        city: Option<String>,
        #[arg(long, default_value = "device.key")]
        key_file: PathBuf,
        #[arg(long, value_parser = mtu_range())]
        mtu: Option<u32>,
        /// Block all non-tunnel traffic, also during a reconnect. The block stays if this
        /// program fails; Ctrl-C (or SIGTERM) removes it, and so does `oxide-client unblock`.
        #[arg(long)]
        kill_switch: bool,
        /// Do not change the DNS configuration. The DNS queries can then go around the tunnel.
        #[arg(long)]
        keep_system_dns: bool,
        /// Rotate the post-quantum PSK every N seconds (single-hop + PQ
        /// only). Omit to disable. E.g. `--rekey-secs 3600`.
        #[arg(long)]
        rekey_secs: Option<u64>,
    },
    /// Join the account's private mesh (P2P overlay of your own devices) and connect.
    Mesh {
        #[arg(long)]
        control_plane: String,
        #[arg(long)]
        account: String,
        /// The endpoint other devices reach this one at, `host:port` (e.g. your public
        /// IP and a forwarded UDP port). This is what peers dial to mesh with you.
        #[arg(long)]
        endpoint: String,
        #[arg(long, default_value = "device.key")]
        key_file: PathBuf,
        #[arg(long, value_parser = mtu_range())]
        mtu: Option<u32>,
    },
    /// Remove the kill switch, the routes and the DNS configuration that a killed client left.
    Unblock,
    /// Remove devices from the account, for example when it has its maximum number. A device that
    /// is connected registers again by itself.
    RemoveDevices {
        #[arg(long)]
        control_plane: String,
        #[arg(long)]
        account: String,
        /// Remove only the device with this public key (base64). Omit to remove all devices.
        #[arg(long)]
        public_key: Option<String>,
    },
    /// Create a new anonymous account via the control plane and print it.
    Account {
        #[arg(long)]
        control_plane: String,
    },
    /// Print a fresh private key (base64), like `wg genkey`.
    Genkey,
    /// Read a private key (base64) on stdin, print its public key, like `wg pubkey`.
    Pubkey,
}

fn mtu_range() -> clap::builder::RangedI64ValueParser<u32> {
    let range = i64::from(InterfaceConfig::MIN_MTU)..=i64::from(InterfaceConfig::MAX_MTU);
    clap::value_parser!(u32).range(range)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    match Cli::parse().cmd {
        Cmd::Genkey => {
            println!("{}", keys::generate_secret().to_base64());
            Ok(())
        }
        Cmd::Pubkey => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            let sk: SecretKey = line
                .trim()
                .parse()
                .context("invalid private key on stdin")?;
            println!("{}", keys::public_from_secret(&sk).to_base64());
            Ok(())
        }
        Cmd::Mesh {
            control_plane,
            account,
            endpoint,
            key_file,
            mtu,
        } => {
            let endpoint = endpoint
                .parse()
                .with_context(|| format!("invalid --endpoint (want host:port): {endpoint}"))?;
            let req = MeshRequest {
                control_plane,
                account,
                endpoint,
                key_file,
                mtu,
            };
            recover_from_crash().await;
            let resolved = resolve_mesh(&req).await?;
            // Mesh is peer-to-peer within your own devices; no kill switch (it carries
            // only mesh traffic, not your default route).
            let device = keys::public_from_secret(&resolved.iface.private_key);
            let tunnel = run_tunnel(
                &resolved.iface,
                resolved.peers,
                None,
                None, // mesh: no liveness watchdog (a peerless mesh is legitimate)
                shutdown_signal(),
                |_| {},
            );
            let renew = keep_registered(
                &req.control_plane,
                &[],
                &req.account,
                device,
                RENEW_INTERVAL,
            );
            tokio::select! {
                r = tunnel => r.map(|_| ()),
                () = renew => unreachable!("the renewal loop does not end"),
            }
        }
        Cmd::Unblock => release_kill_switch().await,
        Cmd::RemoveDevices {
            control_plane,
            account,
            public_key,
        } => {
            let key = public_key
                .map(|k| k.parse())
                .transpose()
                .context("invalid --public-key")?;
            let removed = ControlClient::new(&control_plane)
                .remove_devices(&account.replace(' ', ""), key)
                .await?;
            println!("Removed devices: {removed}");
            Ok(())
        }
        Cmd::Account { control_plane } => {
            let number = ControlClient::new(&control_plane).create_account().await?;
            println!("{}", oxide_common::account::format_grouped(&number));
            eprintln!("Save this account number — it is your only credential.");
            Ok(())
        }
        Cmd::Up {
            config,
            kill_switch,
        } => {
            let cfg =
                Config::load(&config).with_context(|| format!("loading {}", config.display()))?;
            let peers = cfg.peers.iter().map(PeerParams::from_config).collect();
            let result = run_tunnel(
                &cfg.interface,
                peers,
                kill_switch.then_some(&[]), // static config: no control plane to permit
                None,                       // one server, nothing to fail over to
                shutdown_signal(),
                |_| {},
            )
            .await;
            finish(result.map(|_| ()), kill_switch).await
        }
        Cmd::Connect {
            control_plane,
            account,
            server,
            exit,
            entry,
            country,
            city,
            key_file,
            mtu,
            kill_switch,
            keep_system_dns,
            rekey_secs,
        } => {
            let req = ConnectRequest {
                control_plane,
                control_plane_addrs: Vec::new(),
                account,
                server,
                exit,
                entry,
                country,
                city,
                key_file,
                mtu,
                keep_system_dns,
                exclude: Vec::new(),
                measure_delay: true,
                rekey_interval: rekey_secs.map(std::time::Duration::from_secs),
            };
            // Always-on: keep the tunnel up across server death / network changes until the
            // user interrupts. A pinned --server just reconnects to the same one.
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                shutdown_signal().await;
                let _ = stop_tx.send(true);
            });
            // SIGUSR1 = "new identity" (Tor-style new circuit): rotate the device key and
            // reconnect to a different exit. `kill -USR1 <pid>` from a script or shell.
            let (new_id_tx, new_id_rx) = tokio::sync::watch::channel(0u64);
            tokio::spawn(async move {
                let mut usr1 = match tokio::signal::unix::signal(
                    tokio::signal::unix::SignalKind::user_defined1(),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(error = %e, "cannot install SIGUSR1 handler; new-identity disabled");
                        return;
                    }
                };
                while usr1.recv().await.is_some() {
                    info!("SIGUSR1: new identity requested");
                    new_id_tx.send_modify(|v| *v += 1);
                }
            });
            let result = run_supervised(
                req,
                kill_switch,
                ReconnectPolicy::default(),
                stop_rx,
                new_id_rx,
                |_| {},
                |ev| match ev {
                    ConnEvent::Selecting => info!("selecting a server"),
                    ConnEvent::Connecting(i) => {
                        info!(server = ?i.server_id.or(i.exit_id), ip = %i.assigned_ip, "connecting")
                    }
                    ConnEvent::Reconnecting { server, wait } => {
                        warn!(server = %server, ?wait, "link dropped; reconnecting")
                    }
                    ConnEvent::NewIdentity => info!("new identity: rotated key, switching exit"),
                    ConnEvent::Stopped => info!("disconnected"),
                },
            )
            .await;
            finish(result, kill_switch).await
        }
    }
}

/// End a session. A deliberate stop removes the kill switch. After an error the user did not ask
/// for plaintext traffic, so it stays (if it was active) and the message says how to remove it.
async fn finish(result: Result<()>, kill_switch: bool) -> Result<()> {
    match result {
        Ok(()) if kill_switch => release_kill_switch().await,
        Err(e) if kill_switch => {
            warn!("if the kill switch was active, it still is; `oxide-client unblock` removes it");
            Err(e)
        }
        other => other,
    }
}
