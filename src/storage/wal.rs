use crate::security::schedule::ScheduleRule;
use crate::state::BlockEntry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;

// ─── Record-integrity checksum ────────────────────────────────────────────────

/// Compute a simple additive checksum over the bytes of a line for integrity validation.
/// Uses FNV-1a-inspired mixing to give each byte position weight.
fn line_checksum(line: &str) -> u32 {
    let mut h: u32 = 2166136261u32; // FNV offset basis
    for b in line.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(16777619u32); // FNV prime
    }
    h
}

// ─── WAL Entry types sent through the background channel ─────────────────────

#[derive(Debug, serde::Serialize)]
enum WalEntry {
    Query {
        qname: String,
        qtype: u16,
        client_ip: String,
        rcode: u16,
        lat_ms: u32,
        action: &'static str,
    },
    Threat {
        domain: String,
        threat_type: String,
        client_ip: String,
    },
}

const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
pub struct WalSnapshot {
    pub blocks: HashSet<String>,
    pub block_metadata: HashMap<String, BlockEntry>,
    pub whitelist: HashSet<String>,
    pub bypass: HashSet<String>,
    pub instant_enabled: bool,
    pub instant_sources: Vec<String>,
    pub schedules: Vec<ScheduleRule>,
    pub private_mode: Option<bool>,
    pub blocking_enabled: Option<bool>,
    pub ttl_guard_enabled: Option<bool>,
    records: u64,
}

impl WalSnapshot {
    fn apply(&mut self, record: &str) -> io::Result<()> {
        if let Some((key, raw)) = record
            .strip_prefix("+SETTING:")
            .and_then(|v| v.split_once('='))
        {
            let value = Some(raw.parse::<bool>().map_err(io::Error::other)?);
            match key {
                "private" => self.private_mode = value,
                "blocking" => self.blocking_enabled = value,
                "ttl-guard" => self.ttl_guard_enabled = value,
                _ => return Err(io::Error::other("Unknown WAL setting")),
            }
        } else if let Some(data) = record.strip_prefix("+BLOCK:") {
            let entry: BlockEntry = serde_json::from_str(data)?;
            self.blocks.insert(entry.domain.clone());
            self.block_metadata.insert(entry.domain.clone(), entry);
        } else if let Some(kind) = record.strip_prefix("!CLEAR:") {
            match kind {
                "B" => {
                    self.blocks.clear();
                    self.block_metadata.clear();
                }
                "W" => self.whitelist.clear(),
                "BP" => self.bypass.clear(),
                _ => return Err(io::Error::other("Unknown WAL rule collection")),
            }
        } else if record == "!IS_SRC_CLEAR" {
            self.instant_sources.clear();
        } else if let Some(source) = record.strip_prefix("+IS_SRC:") {
            self.instant_sources.push(source.to_owned());
        } else if let Some(value) = record
            .strip_prefix("+IS_ENABLE:")
            .or_else(|| record.strip_prefix("+FB:"))
        {
            self.instant_enabled = value == "1" || value == "true";
        } else if let Some(value) = record.strip_prefix("+SCHEDULE:") {
            let rule: ScheduleRule = serde_json::from_str(value)?;
            self.schedules.retain(|old| old.id != rule.id);
            self.schedules.push(rule);
        } else if let Some(value) = record.strip_prefix("-SCHEDULE:") {
            let id = value.parse::<u64>().map_err(io::Error::other)?;
            self.schedules.retain(|rule| rule.id != id);
        } else if let Some((kind, domain)) = record.split_once(':') {
            if matches!(kind, "+B" | "-B") {
                self.block_metadata.remove(domain);
            }
            let rules = match kind {
                "+B" | "-B" => &mut self.blocks,
                "+W" | "-W" | "+C" | "-C" => &mut self.whitelist,
                "+BP" | "-BP" => &mut self.bypass,
                _ => return Ok(()),
            };
            if kind.starts_with('+') {
                rules.insert(domain.to_owned());
            } else {
                rules.remove(domain);
            }
        }
        Ok(())
    }
}

fn write_record(f: &mut File, payload: &str) -> io::Result<()> {
    if payload.len() + 16 > MAX_RECORD_BYTES || payload.contains(['\r', '\n']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid WAL record length or delimiter",
        ));
    }
    writeln!(f, "{payload} #crc={:08x}", line_checksum(payload))
}

fn read_snapshot(path: &Path, mut event: impl FnMut(&str)) -> io::Result<WalSnapshot> {
    let mut snapshot = WalSnapshot::default();
    let mut reader = BufReader::new(File::open(path)?);
    let mut line = String::new();
    let mut framed = false;
    loop {
        line.clear();
        let count = (&mut reader)
            .take(MAX_RECORD_BYTES as u64 + 1)
            .read_line(&mut line)?;
        if count == 0 {
            break;
        }
        if count > MAX_RECORD_BYTES || !line.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete or oversized WAL record",
            ));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            continue;
        }
        snapshot.records += 1;
        let payload = if let Some((body, crc)) = line.rsplit_once(" #crc=") {
            if crc.len() != 8 || u32::from_str_radix(crc, 16).ok() != Some(line_checksum(body)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("WAL checksum mismatch at record {}", snapshot.records),
                ));
            }
            body
        } else if framed || line.starts_with("P2:") || line.starts_with("E2:") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing WAL checksum",
            ));
        } else {
            // Compatibility with the original unchecksummed WAL, before its first v2 frame.
            line
        };
        if let Some(data) = payload.strip_prefix("P2:") {
            framed = true;
            for record in serde_json::from_str::<Vec<String>>(data)? {
                snapshot.apply(&record)?;
            }
        } else if payload.starts_with("E2:") {
            framed = true;
            event(payload);
        } else if payload.starts_with("Q:") || payload.starts_with("T:") {
            event(payload);
        } else {
            snapshot.apply(payload.trim())?;
        }
    }
    Ok(snapshot)
}

// ─── Public WAL struct ────────────────────────────────────────────────────────

pub struct WalStorage {
    file_path: Arc<String>,
    writer: Arc<Mutex<Option<File>>>,
    total_records: Arc<AtomicU64>,
    /// Background write queue — DNS hot path sends here, never blocks.
    /// Bounded at 4096 entries. Drops on full channel.
    queue_tx: Option<mpsc::SyncSender<WalEntry>>,
    /// Count of dropped telemetry entries when queue is full.
    pub dropped_entries: Arc<AtomicU64>,
    write_failed: Arc<AtomicBool>,
}

impl WalStorage {
    pub fn new(path: &str) -> Self {
        let file = if path == ":memory:" || path.is_empty() {
            None
        } else {
            let open = || -> io::Result<File> {
                let parent = Path::new(path)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                std::fs::create_dir_all(parent)?;
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .read(true)
                    .open(path)?;
                #[cfg(unix)]
                File::open(parent)?.sync_all()?;
                Ok(file)
            };
            match open() {
                Ok(f) => Some(f),
                Err(e) => {
                    tracing::error!("[wal] Failed to open WAL file at {}: {}", path, e);
                    None
                }
            }
        };

        let writer = Arc::new(Mutex::new(file));
        let total_records = Arc::new(AtomicU64::new(0));
        let dropped_entries = Arc::new(AtomicU64::new(0));
        let write_failed = Arc::new(AtomicBool::new(false));
        let queue_tx = if !path.is_empty() && path != ":memory:" {
            let (tx, rx) = mpsc::sync_channel(4096);
            let handle = writer.clone();
            let count = total_records.clone();
            let dropped = dropped_entries.clone();
            let failed = write_failed.clone();
            if let Err(error) = std::thread::Builder::new()
                .name("amardns-wal".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    Self::background_writer(rx, handle, count, dropped, failed);
                })
            {
                tracing::error!(%error, "Could not start WAL writer");
                *writer.lock().expect("new WAL lock") = None;
            }
            Some(tx)
        } else {
            None
        };

        Self {
            file_path: Arc::new(path.to_string()),
            writer,
            total_records,
            queue_tx,
            dropped_entries,
            write_failed,
        }
    }

    /// Returns a cheaply cloneable reference (shares all Arc internals).
    pub fn clone_ref(&self) -> Self {
        Self {
            file_path: Arc::clone(&self.file_path),
            writer: Arc::clone(&self.writer),
            total_records: Arc::clone(&self.total_records),
            queue_tx: self.queue_tx.clone(),
            dropped_entries: Arc::clone(&self.dropped_entries),
            write_failed: self.write_failed.clone(),
        }
    }

    // Disk latency and the compaction mutex never block the DNS runtime's worker threads.
    fn background_writer(
        rx: mpsc::Receiver<WalEntry>,
        writer: Arc<Mutex<Option<File>>>,
        total: Arc<AtomicU64>,
        dropped: Arc<AtomicU64>,
        failed: Arc<AtomicBool>,
    ) {
        let mut batch = Vec::with_capacity(50);
        while let Ok(first) = rx.recv() {
            batch.push(first);
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
            while batch.len() < 50 {
                match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                {
                    Ok(entry) => batch.push(entry),
                    Err(_) => break,
                }
            }
            Self::flush_batch(&mut batch, &writer, &total, &dropped, &failed);
        }
    }

    fn flush_batch(
        batch: &mut Vec<WalEntry>,
        writer: &Arc<Mutex<Option<File>>>,
        total: &Arc<AtomicU64>,
        dropped: &AtomicU64,
        failed: &AtomicBool,
    ) {
        let result = (|| -> io::Result<()> {
            let mut lock = writer
                .lock()
                .map_err(|_| io::Error::other("WAL writer lock poisoned"))?;
            let file = lock
                .as_mut()
                .ok_or_else(|| io::Error::other("WAL unavailable"))?;
            let start = file.metadata()?.len();
            let written = (|| -> io::Result<()> {
                for entry in batch.iter() {
                    write_record(file, &format!("E2:{}", serde_json::to_string(entry)?))?;
                }
                file.flush()
            })();
            if written.is_err() && file.set_len(start).is_err() {
                *lock = None;
            }
            written
        })();
        let count = batch.len() as u64;
        failed.store(result.is_err(), Ordering::Release);
        if let Err(error) = result {
            dropped.fetch_add(count, Ordering::Relaxed);
            tracing::error!(%error, count, "WAL telemetry batch dropped");
        } else {
            total.fetch_add(count, Ordering::Relaxed);
        }
        batch.clear();
    }

    // ─── Hot-path append (non-blocking try_send) ───────────────────────────────

    /// Enqueues a DNS query log entry. Never blocks — drops on backpressure.
    pub fn append_query(
        &self,
        qname: &str,
        qtype: u16,
        client_ip: &str,
        rcode: u16,
        lat_ms: u32,
        action: &'static str,
    ) {
        let Some(tx) = &self.queue_tx else {
            return;
        };
        let entry = WalEntry::Query {
            qname: qname.to_string(),
            qtype,
            client_ip: client_ip.to_string(),
            rcode,
            lat_ms,
            action,
        };
        if tx.try_send(entry).is_err() {
            self.dropped_entries.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Enqueues a threat event. Never blocks — drops on backpressure.
    pub fn append_threat_event(&self, domain: &str, threat_type: &str, client_ip: &str) {
        let Some(tx) = &self.queue_tx else {
            return;
        };
        let entry = WalEntry::Threat {
            domain: domain.to_string(),
            threat_type: threat_type.to_string(),
            client_ip: client_ip.to_string(),
        };
        if tx.try_send(entry).is_err() {
            self.dropped_entries.fetch_add(1, Ordering::Relaxed);
        }
    }

    // ─── Config mutations (direct write — rare admin ops, must be durable) ─────

    fn append_config(&self, records: impl IntoIterator<Item = String>) -> std::io::Result<()> {
        if self.file_path.as_str() == ":memory:" || self.file_path.is_empty() {
            return Ok(());
        }
        let mut lock = self
            .writer
            .lock()
            .map_err(|_| std::io::Error::other("WAL writer lock poisoned"))?;
        let file = lock
            .as_mut()
            .ok_or_else(|| std::io::Error::other("WAL is unavailable"))?;
        let start = file.metadata()?.len();
        let records: Vec<_> = records.into_iter().collect();
        if records.is_empty() {
            return Ok(());
        }
        let payload = format!("P2:{}", serde_json::to_string(&records)?);
        let written = write_record(file, &payload).and_then(|_| file.sync_data());
        self.write_failed.store(written.is_err(), Ordering::Release);
        if let Err(error) = written {
            if let Err(rollback) = file.set_len(start).and_then(|_| file.sync_data()) {
                tracing::error!(%rollback, "Could not roll back failed configuration WAL write");
                *lock = None;
            }
            return Err(error);
        }
        self.total_records.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn add_block_entries(&self, entries: &[BlockEntry]) -> io::Result<()> {
        let records = entries
            .iter()
            .map(|entry| serde_json::to_string(entry).map(|json| format!("+BLOCK:{json}")))
            .collect::<Result<Vec<_>, _>>()?;
        self.append_config(records)
    }

    pub fn append_block(&self, domain: &str) -> std::io::Result<()> {
        self.append_config([format!("+B:{domain}")])
    }

    pub fn append_whitelist(&self, domain: &str) -> std::io::Result<()> {
        self.append_config([format!("+W:{domain}")])
    }

    pub fn append_bypass(&self, domain: &str) -> std::io::Result<()> {
        self.append_config([format!("+BP:{domain}")])
    }

    pub fn add_rules<'a>(
        &self,
        kind: &'static str,
        domains: impl IntoIterator<Item = &'a str>,
    ) -> std::io::Result<()> {
        self.append_config(
            domains
                .into_iter()
                .map(|domain| format!("+{kind}:{domain}")),
        )
    }

    pub fn clear_rules(&self, kind: &'static str) -> io::Result<()> {
        self.append_config([format!("!CLEAR:{kind}")])
    }

    pub fn remove_rules<'a>(
        &self,
        kind: &'static str,
        domains: impl IntoIterator<Item = &'a str>,
    ) -> std::io::Result<()> {
        self.append_config(
            domains
                .into_iter()
                .map(|domain| format!("-{kind}:{domain}")),
        )
    }

    pub fn set_flag(&self, key: &'static str, target: &AtomicBool, value: bool) -> io::Result<()> {
        // Serialize persistence and publication so two concurrent changes cannot replay in reverse.
        static SETTINGS: Mutex<()> = Mutex::new(());
        let _guard = SETTINGS
            .lock()
            .map_err(|_| io::Error::other("settings lock poisoned"))?;
        self.append_config([format!("+SETTING:{key}={value}")])?;
        target.store(value, Ordering::Release);
        Ok(())
    }

    pub fn append_instant_block_state(&self, enabled: bool) -> std::io::Result<()> {
        self.append_config([format!("+IS_ENABLE:{}", u8::from(enabled))])
    }

    pub fn save_instant_block_sources(&self, sources: &[String]) -> std::io::Result<()> {
        self.append_config(
            std::iter::once("!IS_SRC_CLEAR".to_string())
                .chain(sources.iter().map(|source| format!("+IS_SRC:{source}"))),
        )
    }
    // ─── Stats and maintenance ─────────────────────────────────────────────────

    pub fn total_records(&self) -> u64 {
        self.total_records.load(Ordering::Relaxed)
    }

    pub fn recover(&self) -> io::Result<WalSnapshot> {
        if self.file_path.is_empty() || self.file_path.as_str() == ":memory:" {
            return Ok(WalSnapshot::default());
        }
        let guard = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("WAL writer lock poisoned"))?;
        if guard.is_none() {
            return Err(io::Error::other("configured WAL is unavailable"));
        }
        let snapshot = read_snapshot(Path::new(self.file_path.as_str()), |_| {})?;
        self.total_records
            .store(snapshot.records, Ordering::Relaxed);
        Ok(snapshot)
    }

    pub fn add_schedule(&self, rule: &ScheduleRule) -> io::Result<()> {
        self.append_config([format!("+SCHEDULE:{}", serde_json::to_string(rule)?)])
    }

    pub fn remove_schedule(&self, id: u64) -> io::Result<()> {
        self.append_config([format!("-SCHEDULE:{id}")])
    }

    pub fn is_open(&self) -> bool {
        if self.file_path.is_empty() || self.file_path.as_str() == ":memory:" {
            return true;
        }
        if let Ok(lock) = self.writer.lock() {
            lock.is_some() && !self.write_failed.load(Ordering::Acquire)
        } else {
            false
        }
    }

    pub fn get_stats(&self) -> (u64, f64) {
        if let Ok(lock) = self.writer.lock() {
            if let Some(f) = lock.as_ref() {
                if let Ok(meta) = f.metadata() {
                    let bytes = meta.len();
                    let mb = (bytes as f64 / (1024.0 * 1024.0) * 1000.0).round() / 1000.0;
                    return (bytes, mb);
                }
            }
        }
        (0, 0.0)
    }

    pub fn maybe_compact(&self) {
        if self.file_path.as_str() == ":memory:" || self.file_path.is_empty() {
            return;
        }
        let (bytes, _) = self.get_stats();
        if bytes > 15 * 1024 * 1024 || self.total_records.load(Ordering::Relaxed) > 50_000 {
            if let Err(error) = self.compact() {
                tracing::error!(%error, "WAL compaction failed");
            }
        }
    }

    pub fn compact(&self) -> io::Result<()> {
        if self.file_path.is_empty() || self.file_path.as_str() == ":memory:" {
            return Ok(());
        }
        let path = Path::new(self.file_path.as_str());
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("WAL writer lock poisoned"))?;
        if writer.is_none() {
            return Err(io::Error::other("configured WAL is unavailable"));
        }
        let temp = format!("{}.tmp", self.file_path);
        let result = (|| -> io::Result<()> {
            let mut events = VecDeque::<String>::new();
            let mut event_bytes = 0;
            let snapshot = read_snapshot(path, |line| {
                const EVENT_BUDGET: usize = 2 * 1024 * 1024;
                if line.len() > EVENT_BUDGET {
                    return;
                }
                while events.len() >= 3000 || event_bytes + line.len() > EVENT_BUDGET {
                    if let Some(old) = events.pop_front() {
                        event_bytes -= old.len();
                    } else {
                        break;
                    }
                }
                event_bytes += line.len();
                events.push_back(line.to_owned());
            })?;
            if let Err(e) = std::fs::remove_file(&temp)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(e);
            }
            let mut out = OpenOptions::new()
                .create_new(true)
                .append(true)
                .read(true)
                .open(&temp)?;
            let mut count = 0;
            let mut write_policy = |record: String| -> io::Result<()> {
                write_record(
                    &mut out,
                    &format!("P2:{}", serde_json::to_string(&[record])?),
                )?;
                count += 1;
                Ok(())
            };
            for (kind, domains) in [
                ("B", snapshot.blocks),
                ("W", snapshot.whitelist),
                ("BP", snapshot.bypass),
            ] {
                for domain in domains {
                    if kind == "B"
                        && let Some(entry) = snapshot.block_metadata.get(&domain)
                    {
                        write_policy(format!("+BLOCK:{}", serde_json::to_string(entry)?))?;
                    } else {
                        write_policy(format!("+{kind}:{domain}"))?;
                    }
                }
            }
            for (key, value) in [
                ("private", snapshot.private_mode),
                ("blocking", snapshot.blocking_enabled),
                ("ttl-guard", snapshot.ttl_guard_enabled),
            ] {
                if let Some(value) = value {
                    write_policy(format!("+SETTING:{key}={value}"))?;
                }
            }
            if snapshot.instant_enabled {
                write_policy("+IS_ENABLE:1".into())?;
            }
            for source in snapshot.instant_sources {
                write_policy(format!("+IS_SRC:{source}"))?;
            }
            for rule in snapshot.schedules {
                write_policy(format!("+SCHEDULE:{}", serde_json::to_string(&rule)?))?;
            }
            for event in events {
                write_record(&mut out, &event)?;
                count += 1;
            }
            out.sync_all()?;
            std::fs::rename(&temp, path)?;
            *writer = Some(out);
            self.total_records.store(count, Ordering::Relaxed);
            #[cfg(unix)]
            File::open(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
            Ok(())
        })();
        self.write_failed.store(result.is_err(), Ordering::Release);
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_wal() -> std::path::PathBuf {
        let name = format!(
            "amardns-wal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(name)
    }

    #[test]
    fn compaction_preserves_original_on_malformed_input() {
        let path = temporary_wal();
        let wal = WalStorage::new(path.to_str().unwrap());
        wal.append_whitelist("retained.example").unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[0xff, b'\n']).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(wal.recover().is_err());
        assert!(wal.compact().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn legacy_and_framed_policy_survive_compaction_with_multiline_telemetry() {
        let path = temporary_wal();
        std::fs::write(&path, "+W:legacy.example\n").unwrap();
        let wal = WalStorage::new(path.to_str().unwrap());
        let value = AtomicBool::new(false);
        wal.set_flag("private", &value, true).unwrap();
        let rule = ScheduleRule {
            id: 7,
            domain_pattern: "*.example".into(),
            start_hour: 22,
            end_hour: 6,
            tz_offset_hours: 1,
            reason: "quiet hours".into(),
            created_at: 12,
        };
        wal.add_schedule(&rule).unwrap();
        wal.add_rules("B", ["configured.example"]).unwrap();
        let mut events = vec![WalEntry::Threat {
            domain: "display.example".into(),
            threat_type: "line one\nline two".into(),
            client_ip: "192.0.2.1".into(),
        }];
        WalStorage::flush_batch(
            &mut events,
            &wal.writer,
            &wal.total_records,
            &wal.dropped_entries,
            &wal.write_failed,
        );
        wal.compact().unwrap();
        let snap = wal.recover().unwrap();
        assert_eq!(
            snap.blocks,
            HashSet::from(["configured.example".to_owned()])
        );
        assert_eq!(snap.whitelist, HashSet::from(["legacy.example".to_owned()]));
        assert_eq!(snap.private_mode, Some(true));
        assert_eq!(snap.schedules[0].reason, "quiet hours");
        wal.remove_schedule(7).unwrap();
        assert!(wal.recover().unwrap().schedules.is_empty());
        wal.clear_rules("B").unwrap();
        assert!(wal.recover().unwrap().blocks.is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn persistent_rule_write_fails_when_the_wal_cannot_open() {
        let directory = std::env::temp_dir();
        let wal = WalStorage::new(directory.to_str().unwrap());
        assert!(wal.append_block("blocked.example").is_err());
        assert_eq!(wal.total_records(), 0);
    }

    #[test]
    fn test_wal_checksum_and_record_recovery_roundtrip() {
        let temp_dir = std::env::temp_dir().join(format!(
            "amardns_wal_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let wal_path = temp_dir.join("test.wal");
        let wal_path_str = match wal_path.to_str() {
            Some(s) => s.to_string(),
            None => return,
        };

        {
            let wal = WalStorage::new(&wal_path_str);
            assert!(wal.is_open());

            // 1. Add blocks and whitelists
            wal.append_block("malware.com").unwrap();
            wal.append_block("ad.doubleclick.net").unwrap();
            wal.remove_rules("B", ["ad.doubleclick.net"]).unwrap(); // removed
            wal.append_whitelist("trusted.org").unwrap();
            wal.append_whitelist("apple.com").unwrap();
            wal.remove_rules("W", ["apple.com"]).unwrap(); // removed
            wal.append_bypass("trusted-isp.net").unwrap();
            wal.append_bypass("*.bypass.org").unwrap();
            wal.remove_rules("BP", ["*.bypass.org"]).unwrap(); // removed
            wal.append_instant_block_state(true).unwrap();
            wal.save_instant_block_sources(&[
                "*.tracker.com".to_string(),
                "https://example.com/block.txt".to_string(),
            ])
            .unwrap();
        }

        // 3. Re-open WAL in a new instance and verify recovery
        {
            let wal_recovered = WalStorage::new(&wal_path_str);
            let WalSnapshot {
                blocks,
                whitelist: whitelists,
                bypass: bypasses,
                instant_enabled: is_enabled,
                instant_sources: is_sources,
                ..
            } = wal_recovered.recover().unwrap();

            assert!(blocks.contains("malware.com"));
            assert!(!blocks.contains("ad.doubleclick.net")); // properly unblocked
            assert!(whitelists.contains("trusted.org"));
            assert!(!whitelists.contains("apple.com")); // properly unwhitelisted
            assert!(bypasses.contains("trusted-isp.net"));
            assert!(!bypasses.contains("*.bypass.org")); // properly unbypassed
            assert!(is_enabled);
            assert_eq!(is_sources.len(), 2);
            assert_eq!(is_sources[0], "*.tracker.com");
            assert_eq!(is_sources[1], "https://example.com/block.txt");

            // 4. Test compaction preserves state
            wal_recovered.compact().unwrap();
            let WalSnapshot {
                blocks: blocks_after,
                whitelist: whitelists_after,
                bypass: bypasses_after,
                instant_enabled: is_enabled_after,
                instant_sources: is_sources_after,
                ..
            } = wal_recovered.recover().unwrap();
            assert_eq!(blocks, blocks_after);
            assert_eq!(whitelists, whitelists_after);
            assert_eq!(bypasses, bypasses_after);
            assert_eq!(is_enabled, is_enabled_after);
            assert_eq!(is_sources, is_sources_after);
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
