//! A private `/etc` with the `resolv.conf` backend, and a small DNS server for it. The caller
//! must run in a new mount namespace.

use std::net::UdpSocket;
use std::path::Path;
use std::process::Command;

/// The name that [`start`] can resolve, always to 127.0.0.1.
pub const NAME: &str = "control-plane.test";
pub const RESOLV_CONF: &str = "/etc/resolv.conf";
const SERVER: &str = "127.0.0.2";

/// Replace `/etc`, hide systemd-resolved, and start the DNS server. `dir` becomes a private
/// tmpfs, so its files disappear with the namespace.
pub fn start(dir: &Path) {
    // As real root, the initial namespace is visible. Never mount over the files of the host.
    let namespace = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/mnt"));
    if let Ok(init) = namespace("1") {
        assert_ne!(
            namespace("self").unwrap(),
            init,
            "run this test in a new mount namespace (see the top of the file)"
        );
    }
    let etc = dir.join("etc");
    std::fs::create_dir_all(dir).unwrap();
    sh(&format!("mount -t tmpfs tmpfs {}", dir.display()));
    std::fs::create_dir(&etc).unwrap();
    std::fs::write(etc.join("resolv.conf"), format!("nameserver {SERVER}\n")).unwrap();
    std::fs::write(etc.join("nsswitch.conf"), "hosts: files dns\n").unwrap();
    std::fs::write(etc.join("hosts"), "127.0.0.1 localhost\n").unwrap();
    sh(&format!(
        "for f in passwd group ld.so.cache alternatives; do
             if [ -e /etc/$f ]; then cp -RP /etc/$f {etc}/; fi
         done
         mount --bind {etc} /etc
         if [ -d /run/systemd ]; then mount -t tmpfs tmpfs /run/systemd; fi",
        etc = etc.display()
    ));

    let socket = UdpSocket::bind((SERVER, 53)).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&answer(&buf[..n]), from);
        }
    });
}

fn sh(script: &str) {
    let status = Command::new("sh").args(["-ec", script]).status().unwrap();
    assert!(
        status.success(),
        "run this test in a new mount namespace (see the top of the file)"
    );
}

/// The answer to an `A` query is 127.0.0.1. Other queries get an empty answer.
fn answer(query: &[u8]) -> Vec<u8> {
    let name_end = 12 + query[12..].iter().position(|b| *b == 0).unwrap();
    let question = &query[12..name_end + 5];
    let is_a = query[name_end + 1..name_end + 3] == [0, 1];
    let mut reply = query[..2].to_vec();
    reply.extend([0x81, 0x80, 0, 1, 0, u8::from(is_a), 0, 0, 0, 0]);
    reply.extend(question);
    if is_a {
        // A pointer to the name, type A, class IN, TTL 0, 4 bytes.
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1]);
    }
    reply
}
