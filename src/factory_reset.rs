use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

fn reset_marker(db_path: &str) -> PathBuf {
    format!("{db_path}.factory_reset").into()
}

fn token_epoch_path(db_path: &str) -> PathBuf {
    format!("{db_path}.token_epoch").into()
}

#[doc(hidden)]
pub fn cron_stamp_path(db_path: &str) -> String {
    format!("{db_path}.cron_stamp")
}

pub(crate) fn trust_anchor_cache_path(db_path: &str) -> PathBuf {
    parent(Path::new(db_path)).join("root-anchors.signed")
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(parent(path))?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Records the reset before acknowledging it. Startup removes the data before opening the WAL.
pub(crate) fn schedule(db_path: &str) -> io::Result<()> {
    let marker = reset_marker(db_path);
    fs::create_dir_all(parent(&marker))?;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&marker)?
        .sync_all()?;
    sync_parent(&marker)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => sync_parent(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn apply_pending(db_path: &str) -> io::Result<()> {
    let marker = reset_marker(db_path);
    if !marker.try_exists()? {
        return Ok(());
    }
    if !db_path.is_empty() && db_path != ":memory:" {
        remove_if_present(Path::new(db_path))?;
        remove_if_present(Path::new(&format!("{db_path}.tmp")))?;
    }
    remove_if_present(Path::new(&cron_stamp_path(db_path)))?;
    let anchors = trust_anchor_cache_path(db_path);
    remove_if_present(&anchors)?;
    remove_if_present(&anchors.with_extension("signed.tmp"))?;
    remove_if_present(&anchors.with_extension("xml"))?;

    // Store the cutoff before removing the marker so a crash retries the reset.
    // Add one second to reject tokens issued in the same second as the wipe.
    let cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(1);
    let temporary = format!("{db_path}.token_epoch.tmp");
    fs::write(&temporary, cutoff.to_string())?;
    File::open(&temporary)?.sync_all()?;
    let epoch = token_epoch_path(db_path);
    fs::rename(temporary, &epoch)?;
    sync_parent(&epoch)?;
    remove_if_present(&marker)
}

pub(crate) fn token_epoch(db_path: &str) -> io::Result<u64> {
    match fs::read_to_string(token_epoch_path(db_path)) {
        Ok(value) => value
            .trim()
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}

pub(crate) fn restart_after_response(operation: tokio::sync::OwnedMutexGuard<()>) {
    tokio::spawn(async move {
        let _operation = operation;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        #[cfg(unix)]
        if let Ok(binary) = std::env::current_exe() {
            use std::os::unix::process::CommandExt;
            let error = std::process::Command::new(binary)
                .args(std::env::args_os().skip(1))
                .env("AMARDNS_EXEC_GUARD", "1")
                .exec();
            tracing::error!("[factory-reset] Failed to exec a fresh process: {error}");
        }
        std::process::exit(1);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_reset_removes_runtime_data_before_the_wal_is_opened() {
        let directory = std::env::temp_dir().join(format!(
            "amardns-reset-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let db_path = directory.join("amardns.wal");
        let db = db_path.to_str().unwrap();
        let runtime_files = [
            db_path.clone(),
            PathBuf::from(format!("{db}.tmp")),
            PathBuf::from(cron_stamp_path(db)),
            trust_anchor_cache_path(db),
        ];
        for path in &runtime_files {
            fs::write(path, "stale state").unwrap();
        }
        let cert = directory.join("cert.pem");
        fs::write(&cert, "deployment certificate").unwrap();

        schedule(db).unwrap();
        assert!(db_path.exists());
        apply_pending(db).unwrap();

        assert!(runtime_files.iter().all(|path| !path.exists()));
        assert!(!reset_marker(db).exists());
        assert!(token_epoch(db).unwrap() > 0);
        assert_eq!(fs::read_to_string(cert).unwrap(), "deployment certificate");
        fs::write(&db_path, "new state").unwrap();
        apply_pending(db).unwrap();
        assert_eq!(fs::read_to_string(db_path).unwrap(), "new state");

        fs::remove_dir_all(directory).unwrap();
    }
}
