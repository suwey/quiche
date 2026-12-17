// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Engine status cache - persistent state + runtime status for UI consumption.
//!
//! Architecture:
//!
//! ```text
//!   modules ──emit──→ StatusSink (trait)
//!                        │
//!                   CacheStore (impl)
//!                    ├── redb (persistent KV)
//!                    └── engine_status.json (Android UI sync)
//! ```
//!
//! - Modules only depend on `StatusSink`; they never touch redb or JSON.
//! - `CacheStore` is the single consumer that persists to redb and,
//!   on Android, syncs a JSON snapshot for Kotlin to read.
//! - Kotlin reads `engine_status.json` directly — no JNI needed.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::RwLock;
use redb::ReadableDatabase;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// StatusSink trait — what modules depend on
// ---------------------------------------------------------------------------

/// Trait for emitting engine status events.
///
/// Modules call `sink.emit(...)` without knowing where the data goes.
/// The concrete implementation (`CacheStore`) handles persistence.
pub trait StatusSink: Send + Sync {
    fn emit(&self, event: StatusEvent);
}

/// A no-op sink used when caching is not initialised (e.g. tests).
pub struct NullSink;

impl StatusSink for NullSink {
    fn emit(&self, _event: StatusEvent) {}
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// Engine lifecycle phase.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnginePhase {
    Starting,
    LoadingConfig,
    LoadingRules,
    StartingInbound,
    Ready,
    Stopping,
}

/// Severity level for notices.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeLevel {
    Warning,
    Error,
}

/// Status events emitted by engine modules.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StatusEvent {
    Phase(EnginePhase),
    Notice { level: NoticeLevel, msg: String },
    NodeChanged { tag: String },
    ModeChanged { mode: String },
    /// Network snapshot (see `crate::netinfo`); re-emitted whenever the
    /// watcher sees the uplink change.
    Net(crate::netinfo::NetInfo),
}

// ---------------------------------------------------------------------------
// JSON snapshot (what Kotlin reads)
// ---------------------------------------------------------------------------

/// A single notice line for the UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notice {
    pub level: NoticeLevel,
    pub msg: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngineStatus {
    pub running: bool,
    pub phase: String,
    pub started_at: Option<String>,
    pub notices: Vec<Notice>,
    pub selected_node: Option<String>,
    pub mode: String,
    /// Latest network snapshot (`netinfo`): local v4/v6 + NAT verdict,
    /// re-probed on uplink change. Absent until the first probe finishes
    /// (and in Kotlin-written pre-engine status files).
    #[serde(default)]
    pub net: Option<crate::netinfo::NetInfo>,
}

impl Default for EngineStatus {
    fn default() -> Self {
        Self {
            running: false,
            phase: "stopped".into(),
            started_at: None,
            notices: Vec::new(),
            selected_node: None,
            mode: "rule".into(),
            net: None,
        }
    }
}

// ---------------------------------------------------------------------------
// CacheStore — the concrete StatusSink + persistence
// ---------------------------------------------------------------------------

/// Persistent engine state stored in redb.
///
/// These survive engine restarts and process death.
mod keys {
    pub const SELECTED_NODE: &str = "selected_node";
    pub const MODE: &str = "mode";
}

/// In-memory status + persistence layer.
pub struct CacheStore {
    /// In-memory snapshot (cheap reads, no redb I/O for status queries).
    status: RwLock<EngineStatus>,
    /// redb handle for persistent KV (node selection, mode).
    db: Option<redb::Database>,
    /// Directory for `engine_status.json` (Android: filesDir; desktop: None).
    json_dir: Option<PathBuf>,
}

impl CacheStore {
    /// Open (or create) the cache store.
    ///
    /// `db_path` — path to the redb file (e.g. `filesDir/cache.db`).
    /// `json_dir` — directory to write `engine_status.json` (Android only).
    pub fn open(
        db_path: &Path, json_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        let db = redb::Database::create(db_path)
            .map_err(|e| format!("open cache.db: {e}"))?;

        // Ensure the "state" table exists.
        let table_def: redb::TableDefinition<&str, &str> =
            redb::TableDefinition::new("state");
        let txn = db.begin_write().map_err(|e| e.to_string())?;
        txn.open_table(table_def).map_err(|e| e.to_string())?;
        txn.commit().map_err(|e| e.to_string())?;

        // Load persistent values.
        let (selected_node, mode) = {
            let table_def: redb::TableDefinition<&str, &str> =
                redb::TableDefinition::new("state");
            let txn = db.begin_read().map_err(|e| e.to_string())?;
            let table = txn.open_table(table_def).map_err(|e| e.to_string())?;
            let node = table
                .get(keys::SELECTED_NODE)
                .ok()
                .flatten()
                .map(|v| v.value().to_string());
            let mode = table
                .get(keys::MODE)
                .ok()
                .flatten()
                .map(|v| v.value().to_string())
                .unwrap_or_else(|| "rule".into());
            (node, mode)
        };

        // Try to read the existing engine_status.json (written by Kotlin
        // before the engine started, e.g. permission errors).  We preserve
        // those errors so they survive the engine overwriting the file.
        let status = EngineStatus {
            selected_node,
            mode,
            ..Default::default()
        };

        Ok(Self {
            status: RwLock::new(status),
            db: Some(db),
            json_dir,
        })
    }

    /// Create a transient store with no persistence (for tests / fallback).
    pub fn ephemeral() -> Self {
        Self {
            status: RwLock::new(EngineStatus::default()),
            db: None,
            json_dir: None,
        }
    }

    /// Get a snapshot of the current engine status.
    pub fn status(&self) -> EngineStatus {
        self.status.read().clone()
    }

    // -- Persistent helpers --------------------------------------------------

    fn persist(&self, key: &str, value: &str) {
        if let Some(ref db) = self.db {
            let table_def: redb::TableDefinition<&str, &str> =
                redb::TableDefinition::new("state");
            if let Ok(txn) = db.begin_write() {
                if let Ok(mut table) = txn.open_table(table_def) {
                    let _ = table.insert(key, value);
                }
                let _ = txn.commit();
            }
        }
    }

    // -- JSON sync (Android) -------------------------------------------------

    fn sync_json(&self) {
        if let Some(ref dir) = self.json_dir {
            let path = dir.join("engine_status.json");
            let snapshot = self.status.read().clone();
            if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
                let _ = std::fs::write(&path, json);
            }
        }
    }

    // -- Per-group selection persistence -------------------------------------

    /// redb key prefix for select-group selections: `select:{group_tag}`.
    const SELECT_PREFIX: &str = "select:";

    /// Load all persisted group selections (group_tag -> child_tag).
    pub fn get_group_selections(&self) -> HashMap<String, String> {
        let mut result = HashMap::new();
        if let Some(db) = &self.db {
            let table_def: redb::TableDefinition<&str, &str> =
                redb::TableDefinition::new("state");
            if let Ok(txn) = db.begin_read()
                && let Ok(table) = txn.open_table(table_def) {
                    let range = table.range::<&str>(..);
                    if let Ok(iter) = range {
                        for (k, v) in iter.flatten() {
                            let key = k.value();
                            if let Some(group) =
                                key.strip_prefix(Self::SELECT_PREFIX)
                            {
                                result.insert(
                                    group.to_string(),
                                    v.value().to_string(),
                                );
                            }
                        }
                    }
                }
        }
        result
    }

    /// Persist a single group selection to redb.
    pub fn set_group_selection(&self, group: &str, child: &str) {
        let key = format!("{}{group}", Self::SELECT_PREFIX);
        self.persist(&key, child);
    }

    /// Remove a persisted group selection from redb (restore auto mode).
    pub fn clear_group_selection(&self, group: &str) {
        if let Some(db) = &self.db {
            let table_def: redb::TableDefinition<&str, &str> =
                redb::TableDefinition::new("state");
            if let Ok(txn) = db.begin_write() {
                if let Ok(mut table) = txn.open_table(table_def) {
                    let key = format!("{}{group}", Self::SELECT_PREFIX);
                    let _ = table.remove(key.as_str());
                }
                let _ = txn.commit();
            }
        }
    }

    // -- FakeIP persistence ----------------------------------------------------

    /// redb key prefix for fake-ip domain entries: `fakeip:d/{domain}`.
    /// (Domains never contain a `/`-free `d/` prefix collision with the
    /// meta keys below, which use a `#` that is not legal in a DNS name.)
    const FAKEIP_PREFIX: &str = "fakeip:d/";
    /// redb keys for the fake-ip allocation counters (`fakeip:#next4` /
    /// `fakeip:#next6`).
    const FAKEIP_NEXT4: &str = "fakeip:#next4";
    const FAKEIP_NEXT6: &str = "fakeip:#next6";

    /// Load persisted fake-ip entries plus the allocation counters.
    ///
    /// Entries are `(domain, value)` pairs — `value` is opaque here, the
    /// dns module owns the encoding. Restores must tolerate junk values
    /// (config CIDR changes, older formats): parsing happens on the
    /// caller's side.
    pub fn load_fakeip(&self) -> (Vec<(String, String)>, Option<u32>, Option<u64>) {
        let mut entries = Vec::new();
        let (mut next4, mut next6) = (None, None);
        if let Some(db) = &self.db {
            let table_def: redb::TableDefinition<&str, &str> =
                redb::TableDefinition::new("state");
            if let Ok(txn) = db.begin_read()
                && let Ok(table) = txn.open_table(table_def)
                && let Ok(iter) = table.range::<&str>(..)
            {
                for (k, v) in iter.flatten() {
                    let key = k.value();
                    if let Some(domain) = key.strip_prefix(Self::FAKEIP_PREFIX)
                    {
                        entries
                            .push((domain.to_string(), v.value().to_string()));
                    } else if key == Self::FAKEIP_NEXT4 {
                        next4 = v.value().parse().ok();
                    } else if key == Self::FAKEIP_NEXT6 {
                        next6 = v.value().parse().ok();
                    }
                }
            }
        }
        (entries, next4, next6)
    }

    /// Apply a batch of fake-ip changes in one transaction: the `upserts`
    /// `(domain, value)` pairs, then the `deletes`, then both allocation
    /// counters. One commit per batch instead of one per change — a commit
    /// is an fsync (about 6 ms on an SSD), far too slow to run per query.
    ///
    /// `value` is the opaque per-domain record owned by the dns module.
    pub fn save_fakeip_batch(
        &self, upserts: &[(String, String)], deletes: &[String],
        next4: u32, next6: u64,
    ) {
        if upserts.is_empty() && deletes.is_empty() {
            return;
        }
        if let Some(db) = &self.db {
            let table_def: redb::TableDefinition<&str, &str> =
                redb::TableDefinition::new("state");
            if let Ok(txn) = db.begin_write() {
                if let Ok(mut table) = txn.open_table(table_def) {
                    for (domain, value) in upserts {
                        let key = format!("{}{domain}", Self::FAKEIP_PREFIX);
                        let _ = table.insert(key.as_str(), value.as_str());
                    }
                    for domain in deletes {
                        let key = format!("{}{domain}", Self::FAKEIP_PREFIX);
                        let _ = table.remove(key.as_str());
                    }
                    let _ = table.insert(
                        Self::FAKEIP_NEXT4,
                        next4.to_string().as_str(),
                    );
                    let _ = table.insert(
                        Self::FAKEIP_NEXT6,
                        next6.to_string().as_str(),
                    );
                }
                let _ = txn.commit();
            }
        }
    }
}

impl StatusSink for CacheStore {
    fn emit(&self, event: StatusEvent) {
        {
            let mut s = self.status.write();
            match &event {
                StatusEvent::Phase(p) => {
                    s.phase = format!("{:?}", p).to_lowercase();
                    match p {
                        EnginePhase::Starting => {
                            s.running = true;
                            s.started_at =
                                Some(chrono::Local::now().to_rfc3339());
                            s.notices.clear();
                        },
                        EnginePhase::Ready => {
                            s.phase = "ready".into();
                        },
                        EnginePhase::Stopping => {
                            s.phase = "stopping".into();
                        },
                        _ => {},
                    }
                },
                StatusEvent::Notice { level, msg } => {
                    s.notices.push(Notice {
                        level: level.clone(),
                        msg: msg.clone(),
                    });
                },
                StatusEvent::NodeChanged { tag } => {
                    s.selected_node = Some(tag.clone());
                },
                StatusEvent::ModeChanged { mode } => {
                    s.mode = mode.clone();
                },
                StatusEvent::Net(info) => {
                    s.net = Some(info.clone());
                },
            }
        }

        // Persist specific events to redb.
        match &event {
            StatusEvent::NodeChanged { tag } => {
                self.persist(keys::SELECTED_NODE, tag);
            },
            StatusEvent::ModeChanged { mode } => {
                self.persist(keys::MODE, mode);
            },
            _ => {},
        }

        // Sync JSON snapshot.
        self.sync_json();

        log::debug!("status event: {:?}", event);
    }
}

/// Convenience: Arc<dyn StatusSink> that modules hold.
pub type SharedSink = Arc<dyn StatusSink>;

#[cfg(test)]
mod tests {
    use super::*;

    /// Open a CacheStore on a process-unique tempdir redb file.
    fn test_store(tag: &str) -> (CacheStore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "anywhere-cache-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store =
            CacheStore::open(&dir.join("cache.db"), None).unwrap();
        (store, dir)
    }

    #[test]
    fn fakeip_save_load_delete_roundtrip() {
        let (store, dir) = test_store("fakeip");
        store.save_fakeip_batch(
            &[
                ("a.test".into(), "1|198.18.0.1|fdfe:dcba:9876::2".into()),
                ("b.test".into(), "2|198.18.0.2|fdfe:dcba:9876::3".into()),
            ],
            &[],
            3,
            2,
        );

        let (entries, next4, next6) = store.load_fakeip();
        assert_eq!(entries.len(), 2);
        assert!(entries.contains(&("a.test".into(), "1|198.18.0.1|fdfe:dcba:9876::2".into())));
        assert_eq!(next4, Some(3));
        assert_eq!(next6, Some(2));

        // Delete only removes the domain entry, not the counters.
        store.save_fakeip_batch(&[], &["a.test".into()], 3, 2);
        let (entries, next4, next6) = store.load_fakeip();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "b.test");
        assert_eq!(next4, Some(3));
        assert_eq!(next6, Some(2));

        // Within one batch a delete outranks an upsert of the same domain.
        store.save_fakeip_batch(
            &[("c.test".into(), "3|198.18.0.3|fdfe:dcba:9876::4".into())],
            &["c.test".into(), "b.test".into()],
            4,
            3,
        );
        let (entries, next4, next6) = store.load_fakeip();
        assert!(entries.is_empty());
        assert_eq!((next4, next6), (Some(4), Some(3)));

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fakeip_load_on_fresh_store_is_empty() {
        let (store, dir) = test_store("fresh");
        let (entries, next4, next6) = store.load_fakeip();
        assert!(entries.is_empty());
        assert_eq!(next4, None);
        assert_eq!(next6, None);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fakeip_ephemeral_store_is_a_noop() {
        let store = CacheStore::ephemeral();
        store.save_fakeip_batch(
            &[("a.test".into(), "1|198.18.0.1|fdfe:dcba:9876::2".into())],
            &[],
            2,
            1,
        );
        let (entries, next4, next6) = store.load_fakeip();
        assert!(entries.is_empty());
        assert_eq!(next4, None);
        assert_eq!(next6, None);
    }
}
