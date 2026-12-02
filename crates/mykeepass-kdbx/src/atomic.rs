//! Atomic local file persistence (write sibling temp file + `sync_all` + rename).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::RngCore;

/// Atomically writes `data` to `target_path` by writing to a sibling temporary
/// file, flushing and calling `sync_all`, and renaming into place.
///
/// If writing fails before the rename completes, the temporary file is removed
/// and any existing file at `target_path` remains untouched.
///
/// # Errors
/// Returns [`std::io::Error`] if creating, writing, syncing, or renaming fails.
pub fn atomic_write(target_path: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.kdbx");

    let (mut tmp_file, tmp_path) = create_unique_sibling_temp(parent, file_name)?;

    let write_result = (|| -> std::io::Result<()> {
        tmp_file.write_all(data)?;
        tmp_file.flush()?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    drop(tmp_file);

    if let Err(err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Best-effort directory metadata fsync on Unix.
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn create_unique_sibling_temp(parent: &Path, base_name: &str) -> std::io::Result<(File, PathBuf)> {
    let mut rng = rand::rngs::OsRng;
    for _ in 0..32 {
        let mut suffix_bytes = [0u8; 8];
        rng.fill_bytes(&mut suffix_bytes);
        let suffix = hex::encode(suffix_bytes);
        let candidate = parent.join(format!(".{base_name}.{suffix}.tmp"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary sibling file",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_creates_and_replaces_file() -> std::io::Result<()> {
        let mut suffix = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!("mykeepass-atomic-{}", hex::encode(suffix)));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("test.kdbx");

        atomic_write(&path, b"first version")?;
        assert_eq!(std::fs::read(&path)?, b"first version");

        atomic_write(&path, b"second version")?;
        assert_eq!(std::fs::read(&path)?, b"second version");

        // Ensure no leftover .tmp files remain.
        let entries: Vec<_> = std::fs::read_dir(&dir)?.filter_map(Result::ok).collect();
        assert_eq!(entries.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
