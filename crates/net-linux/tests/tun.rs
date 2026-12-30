//! The tunnel interface as the daemons create it, in a private network namespace:
//!
//! ```text
//! unshare -Urn cargo test -p oxide-net-linux --test tun -- --ignored
//! ```
#![cfg(target_os = "linux")]

use std::process::Command;

use oxide_common::keys::{generate_secret, public_from_secret};
use oxide_common::Config;
use oxide_net_linux::{bring_up_interface, Netlink};

/// The default queue of 500 packets drops bursts on a long path, which limits the upload.
#[tokio::test]
#[ignore = "creates a TUN device; run in a private network namespace"]
async fn the_tunnel_interface_gets_a_long_transmit_queue() {
    let cfg = Config::from_toml_str(&format!(
        "[interface]\nprivate_key = \"{}\"\naddress = \"10.8.0.2/24\"\n\
         [[peer]]\npublic_key = \"{}\"\nallowed_ips = [\"10.8.0.0/24\"]\n",
        generate_secret().to_base64(),
        public_from_secret(&generate_secret()).to_base64(),
    ))
    .unwrap();
    let nl = Netlink::connect().unwrap();
    let _tun = bring_up_interface(&nl, "oxide-q", &cfg.interface)
        .await
        .unwrap();
    let out = Command::new("ip")
        .args(["-o", "link", "show", "oxide-q"])
        .output()
        .unwrap();
    let link = String::from_utf8(out.stdout).unwrap();
    assert!(link.trim_end().contains("qlen 10000"), "{link}");
}
