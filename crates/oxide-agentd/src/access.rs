//! Who can control the agent.
//!
//! A person who can send `Connect` can send all the traffic of this host to a server of their
//! own. So the socket is open to root and to one group, never to all local users. The kernel
//! checks the mode of the socket at `connect`. The agent also checks the credentials of each
//! connection, in case the mode of the socket changes later.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, DirBuilderExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result};
use tokio::net::{UnixListener, UnixStream};
use tracing::warn;

/// The group that can use the agent, if it exists and there is no `--socket-group`.
const DEFAULT_GROUP: &str = "oxide";

/// The id of the group for the socket. `None` means that only root can use the agent.
pub fn socket_group(requested: Option<&str>) -> Result<Option<u32>> {
    match (requested, group_id(requested.unwrap_or(DEFAULT_GROUP))?) {
        (_, Some(gid)) => Ok(Some(gid)),
        (Some(name), None) => anyhow::bail!("there is no group `{name}`"),
        (None, None) => {
            warn!("there is no group `{DEFAULT_GROUP}`, so only root can use the agent");
            Ok(None)
        }
    }
}

fn group_id(name: &str) -> Result<Option<u32>> {
    let name = std::ffi::CString::new(name).context("bad group name")?;
    // SAFETY: the name is a valid C string. No other code of the agent uses the group database, so
    // the static result does not change while it is read.
    unsafe {
        let group = libc::getgrnam(name.as_ptr());
        Ok((!group.is_null()).then(|| (*group).gr_gid))
    }
}

/// Listen on `socket` with mode 0660 for `group`, or 0600 without a group. A new parent directory
/// gets the same access.
pub fn bind(socket: &Path, group: Option<u32>) -> Result<UnixListener> {
    if let Some(dir) = socket.parent().filter(|d| !d.exists()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        chown(dir, None, group)
            .with_context(|| format!("setting the group of {}", dir.display()))?;
    }
    // Clear a stale socket.
    let _ = std::fs::remove_file(socket);
    // SAFETY: `umask` has no memory effects. It closes the moment between `bind` and `chmod`.
    let old = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(socket);
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    let listener = listener.with_context(|| format!("binding {}", socket.display()))?;
    if group.is_some() {
        chown(socket, None, group)
            .and_then(|()| std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660)))
            .with_context(|| format!("setting the group of {}", socket.display()))?;
    }
    Ok(listener)
}

/// Whether the process at the other end can control the agent.
pub fn permitted(stream: &UnixStream, group: Option<u32>) -> io::Result<bool> {
    let peer = stream.peer_cred()?;
    // SAFETY: `geteuid` has no preconditions.
    let own_uid = unsafe { libc::geteuid() };
    let mut groups = peer_groups(stream)?;
    groups.push(peer.gid());
    Ok(may_control(peer.uid(), &groups, own_uid, group))
}

fn may_control(uid: u32, groups: &[u32], own_uid: u32, group: Option<u32>) -> bool {
    uid == 0 || uid == own_uid || group.is_some_and(|g| groups.contains(&g))
}

/// The supplementary groups of the peer. A user is usually a member of the group through these.
#[cfg(target_os = "linux")]
fn peer_groups(stream: &UnixStream) -> io::Result<Vec<u32>> {
    let mut groups = vec![0u32; 64];
    loop {
        let mut len = std::mem::size_of_val(&groups[..]) as libc::socklen_t;
        // SAFETY: the buffer is valid for `len` bytes, and the kernel writes no more than that.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERGROUPS,
                groups.as_mut_ptr().cast(),
                &mut len,
            )
        };
        let count = len as usize / size_of::<u32>();
        if rc == 0 {
            groups.truncate(count);
            return Ok(groups);
        }
        let e = io::Error::last_os_error();
        // The buffer was too small. The kernel gives the necessary length.
        if e.raw_os_error() != Some(libc::ERANGE) || count <= groups.len() {
            return Err(e);
        }
        groups.resize(count, 0);
    }
}

#[cfg(not(target_os = "linux"))]
fn peer_groups(_stream: &UnixStream) -> io::Result<Vec<u32>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_root_the_agent_user_and_the_group_have_access() {
        assert!(may_control(0, &[0], 0, None));
        assert!(may_control(1000, &[1000], 1000, None));
        assert!(!may_control(1000, &[1000], 0, None));
        assert!(!may_control(1000, &[1000, 998], 0, Some(997)));
        assert!(may_control(1000, &[1000, 997], 0, Some(997)));
    }

    #[test]
    fn a_group_that_does_not_exist_is_an_error_only_if_requested() {
        assert!(socket_group(Some("no-such-group-oxide")).is_err());
        assert_eq!(group_id("root").unwrap(), Some(0));
    }

    #[tokio::test]
    async fn the_socket_is_open_to_the_group_and_not_to_others() {
        let dir = std::env::temp_dir().join(format!("oxide-access-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let socket = dir.join("run/agent.sock");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // SAFETY: `getegid` has no preconditions.
        let own_group = unsafe { libc::getegid() };

        let listener = bind(&socket, None).unwrap();
        assert_eq!(mode(&socket), 0o600);
        assert_eq!(mode(socket.parent().unwrap()), 0o750);
        drop(listener);

        let listener = bind(&socket, Some(own_group)).unwrap();
        assert_eq!(mode(&socket), 0o660);
        let _client = UnixStream::connect(&socket).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        assert!(permitted(&server, None).unwrap());
        // The kernel gives the groups of this process.
        let mut own = vec![0; 1024];
        // SAFETY: the buffer has room for 1024 ids.
        let n = unsafe { libc::getgroups(1024, own.as_mut_ptr()) };
        own.truncate(n as usize);
        assert_eq!(peer_groups(&server).unwrap(), own);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
