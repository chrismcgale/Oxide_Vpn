//! Files that hold secrets: device keys, server configs, the control-plane database.
//!
//! The mode is set when the file is opened, not after the write, so there is no moment at which
//! another user can open the file. On systems other than Unix the mode is not set.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Write `contents` to `path` with mode 0600, atomically.
///
/// The data goes to a new file beside `path`, and a rename then replaces `path`. So a crash
/// leaves the old file or the new one, and an old file with a wider mode is not reused. If `path`
/// is not a regular file (for example `/dev/stdout`), the data goes directly to it.
pub fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let target = match std::fs::metadata(path) {
        Ok(m) if !m.is_file() => {
            return OpenOptions::new()
                .write(true)
                .open(path)?
                .write_all(contents)
        }
        Ok(_) => path.canonicalize()?, // replace the file, not a symlink to it
        Err(e) if e.kind() == io::ErrorKind::NotFound => path.to_path_buf(),
        Err(e) => return Err(e),
    };
    let tmp = temp_sibling(&target)?;
    let _ = std::fs::remove_file(&tmp); // from a crashed process with the same id
    let written = create_private(&tmp).and_then(|mut file| {
        file.write_all(contents)?;
        file.sync_all()
    });
    written
        .and_then(|()| std::fs::rename(&tmp, &target))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// Create `path` with mode 0600. Fails if it exists, also if it is a symlink.
fn create_private(path: &Path) -> io::Result<File> {
    private_options().create_new(true).open(path)
}

fn temp_sibling(target: &Path) -> io::Result<PathBuf> {
    let name = target
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(format!(".{}.tmp", std::process::id()));
    Ok(target.with_file_name(tmp))
}

/// Read a file that holds a secret. If other local users can use the file, write a warning to
/// standard error. It is not an error, because a program that ran before must still start.
pub fn read_to_string(path: &Path) -> io::Result<String> {
    if let Some(warning) = exposed(path) {
        eprintln!("warning: {warning}");
    }
    std::fs::read_to_string(path)
}

/// The warning for a secret file that the group or other users can use.
#[cfg(unix)]
fn exposed(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).ok()?;
    let mode = meta.permissions().mode() & 0o777;
    (meta.is_file() && mode & 0o077 != 0).then(|| {
        let path = path.display();
        format!("{path} holds a secret, but its mode is {mode:04o}. Correct it: chmod 600 {path}")
    })
}

#[cfg(not(unix))]
fn exposed(_path: &Path) -> Option<String> {
    None
}

/// Make sure that `path` exists and that only its owner can use it, for a program that opens the
/// file itself (SQLite). A new file is empty with mode 0600. An existing file loses the
/// permissions of the group and of other users.
pub fn ensure_private(path: &Path) -> io::Result<()> {
    match create_private(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => restrict(path),
        other => other.map(|_| ()),
    }
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if mode & 0o077 == 0 {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o700))
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("oxide-secret-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            TestDir(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn write_with_mode(path: &Path, contents: &str, mode: u32) {
        std::fs::write(path, contents).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn an_open_reader_of_an_old_public_file_cannot_see_the_new_secret() {
        let dir = TestDir::new("reader");
        let path = dir.0.join("key");
        write_with_mode(&path, "old", 0o644);
        let mut reader = File::open(&path).unwrap();

        write(&path, b"secret").unwrap();
        let mut seen = String::new();
        reader.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "old");
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        assert_eq!(mode(&path), 0o600);
        // No temporary file is left.
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn a_symlink_stays_and_its_target_is_replaced() {
        let dir = TestDir::new("symlink");
        let (target, link) = (dir.0.join("target"), dir.0.join("link"));
        write_with_mode(&target, "old", 0o644);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write(&link, b"secret").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"secret");
        assert_eq!(mode(&target), 0o600);
    }

    #[test]
    fn a_secret_that_others_can_read_gives_a_warning() {
        let dir = TestDir::new("exposed");
        let path = dir.0.join("key");
        for (mode, exposed_to_others) in [(0o600, false), (0o400, false), (0o640, true)] {
            write_with_mode(&path, "secret", mode);
            assert_eq!(exposed(&path).is_some(), exposed_to_others, "{mode:o}");
            assert_eq!(read_to_string(&path).unwrap(), "secret");
            std::fs::remove_file(&path).unwrap();
        }
        assert!(exposed(&path).is_none());
        assert!(read_to_string(&path).is_err());
    }

    #[test]
    fn ensure_private_creates_or_restricts_and_keeps_the_contents() {
        let dir = TestDir::new("ensure");
        let path = dir.0.join("db");
        ensure_private(&path).unwrap();
        assert_eq!(mode(&path), 0o600);

        write_with_mode(&path, "rows", 0o664);
        ensure_private(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"rows");
    }
}
