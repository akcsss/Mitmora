//! Files that are never seen half-written.
//!
//! The contents go to a temporary file in the same directory, which takes the real name once it
//! is complete. After a crash or a full disk the file is what it was before.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use tempfile::NamedTempFile;

/// Lets `write` produce the contents of the file at `path`, replacing one that exists. Waits
/// until they are on the disk, so a power failure does no harm either.
pub fn replace_file<T>(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> io::Result<T>,
) -> io::Result<T> {
    replace(path, write, |file| file.sync_all())
}

/// Like [`replace_file`] without waiting for the disk, which takes several milliseconds. For
/// data written so often that losing it in a power failure is the lesser evil.
pub fn replace_file_unsynced<T>(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> io::Result<T>,
) -> io::Result<T> {
    replace(path, write, |_| Ok(()))
}

fn replace<T>(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> io::Result<T>,
    settle: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<T> {
    let mut file = beside(path)?;
    let mut writer = BufWriter::new(&mut file);
    let result = write(&mut writer)?;
    writer.flush()?;
    drop(writer);
    settle(file.as_file())?;
    file.persist(path)?;
    Ok(result)
}

/// Creates the file `path` with `contents` that only the current user may read. Fails with
/// [`io::ErrorKind::AlreadyExists`] rather than replacing a file.
pub fn create_secret_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    // Temporary files belong to the user alone on Unix. On Windows they inherit the access
    // rights of the directory, which may be outside the user profile, so these are cut off
    // before the first byte is written.
    let mut file = beside(path)?;
    #[cfg(windows)]
    crate::secret::restrict_new_secret(file.path())?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}

fn beside(path: &Path) -> io::Result<NamedTempFile> {
    let directory = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    NamedTempFile::new_in(directory.unwrap_or(Path::new(".")))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn a_failed_write_leaves_the_old_file_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        replace_file(&path, |out| out.write_all(b"old")).unwrap();
        let failed = replace_file(&path, |out| {
            out.write_all(b"half")?;
            Err::<(), _>(io::Error::other("disk full"))
        });
        assert!(failed.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(replace_file(&path, |out| out.write(b"new")).unwrap(), 3);
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn secrets_never_replace_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.pem");
        create_secret_file(&path, b"first").unwrap();
        let again = create_secret_file(&path, b"second").unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }
}
