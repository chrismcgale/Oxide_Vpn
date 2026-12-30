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
use oxide_common::agent::DEFAULT_SOCKET;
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

/// Listen on `socket` with mode 0660 for `group`, or 0600 without a group. The parent directory
/// gets the same access if it is new, or if it is the default one, which belongs to the agent. A
/// different directory does not change, because other programs can use it.
pub fn bind(socket: &Path, group: Option<u32>) -> Result<UnixListener> {
    let dir = socket.parent().unwrap_or(Path::new("/"));
    if !dir.exists() || is_own_dir(dir) {
        give_dir(dir, group)?;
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

fn is_own_dir(dir: &Path) -> bool {
    Some(dir) == Path::new(DEFAULT_SOCKET).parent()
}

/// Create `dir` if necessary, and open it only to `group`. The group can be newer than the
/// directory, so an old directory also changes.
fn give_dir(dir: &Path, group: Option<u32>) -> Result<()> {
    let mode = 0o750;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
        .and_then(|()| chown(dir, None, group))
        .and_then(|()| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)))
        .with_context(|| format!("setting the access to {}", dir.display()))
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

    /// `bind` changes the umask of the whole process, so a directory that another test makes at
    /// that moment gets no search permission. The tests that bind take this lock.
    static UMASK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

    /// The group `oxide` can be made after the first start of the agent.
    #[tokio::test]
    async fn an_old_directory_gets_the_group_at_the_next_start() {
        let _umask = UMASK.lock().await;
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("oxide-old-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let set = |mode| {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let access = || {
            let m = std::fs::metadata(&dir).unwrap();
            (m.permissions().mode() & 0o777, m.gid())
        };
        // A user can give a file to each of their groups.
        let mut groups = vec![0; 1024];
        // SAFETY: the buffer has room for 1024 ids.
        let n = unsafe { libc::getgroups(1024, groups.as_mut_ptr()) };
        groups.truncate(n as usize);
        let old = access().1;
        let new = groups.into_iter().find(|g| *g != old).unwrap_or(old);

        set(0o700);
        give_dir(&dir, Some(new)).unwrap();
        assert_eq!(access(), (0o750, new));

        // A directory from `--socket` can belong to other programs.
        assert!(is_own_dir(Path::new("/run/oxide")) && !is_own_dir(Path::new("/run")));
        set(0o755);
        bind(&dir.join("agent.sock"), Some(old)).unwrap();
        assert_eq!(access(), (0o755, new));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_socket_is_open_to_the_group_and_not_to_others() {
        let _umask = UMASK.lock().await;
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
