//! `provision` and the SQLite database must not be readable by other users, with the usual
//! umask of 022. Runs the real `oxide-serverd` binary against an in-process control plane.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use oxide_control_plane::{db, serve, AppState};

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn provision_output_and_database_are_private() {
    let dir = std::env::temp_dir().join(format!("oxide-provision-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (db_path, config) = (dir.join("cp.db"), dir.join("server.toml"));

    let pool = db::connect(&db_path.to_string_lossy()).await.unwrap();
    let state = AppState::new(pool).with_admin_token(Some("test-admin".into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { serve(listener, state).await.unwrap() });

    let (binary, out) = (env!("CARGO_BIN_EXE_oxide-serverd"), config.clone());
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("sh")
            .args(["-c", "umask 022; exec \"$0\" \"$@\"", binary])
            .args(["provision", "--control-plane", &url, "--id", "s1"])
            .args(["--endpoint", "203.0.113.7:51820", "--pq", "--out"])
            .arg(out)
            .env("OXIDE_ADMIN_TOKEN", "test-admin")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    // Oxide has no resolver, so the operator must know that one is necessary.
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Run a DNS resolver"), "{text}");

    assert!(std::fs::read_to_string(&config)
        .unwrap()
        .contains("pq_private_seed"));
    assert_eq!(mode(&config), 0o600);
    assert_eq!(mode(&db_path), 0o600);
    let wal = dir.join("cp.db-wal");
    assert!(wal.exists());
    assert_eq!(mode(&wal), 0o600);
    std::fs::remove_dir_all(&dir).unwrap();
}
