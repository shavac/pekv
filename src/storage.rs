use crate::error::PekvError;
use crate::lease::LeaseId;
use crate::scope::{NameScope, ScopePattern};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const DEFAULT_SHARDS: usize = 32;

/// Lock-striped concurrent hash map used for hot in-memory KV state caching.
pub struct DashMap<K, V> {
    shards: Vec<RwLock<HashMap<K, V>>>,
    hasher: RandomState,
}

impl<K, V> std::fmt::Debug for DashMap<K, V>
where
    K: Eq + Hash,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DashMap")
            .field("shards", &self.shards.len())
            .field("len", &self.len())
            .finish()
    }
}

impl<K, V> Default for DashMap<K, V>
where
    K: Eq + Hash,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> DashMap<K, V>
where
    K: Eq + Hash,
{
    /// Create a [`DashMap`] with the default shard count (`32`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_shards(DEFAULT_SHARDS)
    }

    /// Create a [`DashMap`] with an explicit `shard_count`.
    #[must_use]
    pub fn with_shards(shard_count: usize) -> Self {
        let count = shard_count.max(1);
        let mut shards = Vec::with_capacity(count);
        for _ in 0..count {
            shards.push(RwLock::new(HashMap::new()));
        }
        Self {
            shards,
            hasher: RandomState::new(),
        }
    }

    fn shard_index(&self, key: &K) -> usize {
        let hash = self.hasher.hash_one(key);
        (hash as usize) % self.shards.len()
    }

    /// Return a clone of the value for `key`, if present.
    #[must_use]
    pub fn get(&self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        let idx = self.shard_index(key);
        self.shards[idx].read().get(key).cloned()
    }

    /// Return `true` if `key` exists in the map.
    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        let idx = self.shard_index(key);
        self.shards[idx].read().contains_key(key)
    }

    /// Insert or replace `key` with `value`, returning any previous value.
    pub fn insert(&self, key: K, value: V) -> Option<V> {
        let idx = self.shard_index(&key);
        self.shards[idx].write().insert(key, value)
    }

    /// Remove `key` from the map, returning the removed value if present.
    pub fn remove(&self, key: &K) -> Option<V> {
        let idx = self.shard_index(key);
        self.shards[idx].write().remove(key)
    }

    /// Return the total number of entries across all shards.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.read().len()).sum()
    }

    /// Return `true` if every shard is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shards.iter().all(|s| s.read().is_empty())
    }

    /// Remove all entries across all shards.
    pub fn clear(&self) {
        for shard in &self.shards {
            shard.write().clear();
        }
    }

    /// Retain only entries satisfying `predicate`.
    pub fn retain<F>(&self, mut predicate: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        for shard in &self.shards {
            shard.write().retain(&mut predicate);
        }
    }

    /// Collect cloned `(key, value)` pairs across all shards.
    #[must_use]
    pub fn iter_cloned(&self) -> Vec<(K, V)>
    where
        K: Clone,
        V: Clone,
    {
        let mut out = Vec::new();
        for shard in &self.shards {
            let guard = shard.read();
            for (k, v) in guard.iter() {
                out.push((k.clone(), v.clone()));
            }
        }
        out
    }
}

/// Persisted or in-memory versioned value record managed by `pekv`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KvRecord {
    /// Target hierarchical scope of this record.
    pub scope: NameScope,
    /// JSON payload stored at this scope.
    pub value: serde_json::Value,
    /// Global revision when this key was created.
    pub create_revision: u64,
    /// Global revision when this key was last modified.
    pub mod_revision: u64,
    /// Per-key monotonic modification counter starting at `1`.
    pub version: u64,
    /// Optional ephemeral lease governing this key's lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<LeaseId>,
    /// Whether this record is backed by persistent storage.
    pub persistent: bool,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at_ms: i64,
}

/// Abstraction over persistent or host-adapted storage backends.
///
/// Hosts can implement this trait to bridge custom storage formats (such as legacy JSON files
/// or host-managed SQL/embedded databases) directly into [`StorageEngine`].
pub trait KvBackend: Send + Sync + 'static {
    /// Load every persisted `(key, value_bytes)` entry on startup.
    fn load_all(&self) -> Result<Vec<(String, Vec<u8>)>, PekvError>;
    /// Retrieve a single persisted entry by `key`.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, PekvError>;
    /// Persist `value` bytes under `key`.
    fn put(&self, key: &str, value: &[u8]) -> Result<(), PekvError>;
    /// Persist multiple `(key, value_bytes)` entries atomically when supported by the backend.
    fn put_batch(&self, entries: &[(String, Vec<u8>)]) -> Result<(), PekvError> {
        for (k, v) in entries {
            self.put(k, v)?;
        }
        Ok(())
    }
    /// Remove a single entry by `key`, returning `true` if it existed.
    fn delete(&self, key: &str) -> Result<bool, PekvError>;
    /// Remove multiple keys, returning the number of deleted entries.
    fn delete_batch(&self, keys: &[String]) -> Result<usize, PekvError> {
        let mut deleted = 0usize;
        for k in keys {
            if self.delete(k)? {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    /// Indicates whether calls perform blocking disk I/O and should be offloaded via `spawn_blocking`
    /// in async helper methods.
    fn is_blocking(&self) -> bool {
        true
    }
}

/// Pure in-memory [`KvBackend`] for ephemeral runs, testing, or memory-only deployments.
#[derive(Debug, Default)]
pub struct MemoryKvBackend {
    data: RwLock<BTreeMap<String, Vec<u8>>>,
}

impl MemoryKvBackend {
    /// Construct an empty [`MemoryKvBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KvBackend for MemoryKvBackend {
    fn load_all(&self) -> Result<Vec<(String, Vec<u8>)>, PekvError> {
        Ok(self
            .data
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, PekvError> {
        Ok(self.data.read().get(key).cloned())
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), PekvError> {
        self.data.write().insert(key.to_string(), value.to_vec());
        Ok(())
    }

    fn put_batch(&self, entries: &[(String, Vec<u8>)]) -> Result<(), PekvError> {
        let mut guard = self.data.write();
        for (k, v) in entries {
            guard.insert(k.clone(), v.clone());
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<bool, PekvError> {
        Ok(self.data.write().remove(key).is_some())
    }

    fn delete_batch(&self, keys: &[String]) -> Result<usize, PekvError> {
        let mut guard = self.data.write();
        let mut count = 0usize;
        for k in keys {
            if guard.remove(k).is_some() {
                count += 1;
            }
        }
        Ok(count)
    }

    fn is_blocking(&self) -> bool {
        false
    }
}

#[cfg(feature = "redb")]
/// `redb`-backed [`KvBackend`] implementation.
pub mod redb_backend {
    use super::KvBackend;
    use crate::error::PekvError;
    use redb::{Database, ReadableTable, TableDefinition};
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    /// Default `redb` table name used by [`RedbKvBackend`].
    pub const DEFAULT_REDB_KV_TABLE: &str = "pekv_kv";

    /// Embedded ACID [`KvBackend`] backed by `redb`.
    pub struct RedbKvBackend {
        db: Arc<Database>,
        table_name: &'static str,
    }

    impl std::fmt::Debug for RedbKvBackend {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RedbKvBackend")
                .field("table_name", &self.table_name)
                .finish_non_exhaustive()
        }
    }

    impl RedbKvBackend {
        /// Open or create a `redb` database file at `db_path` using [`DEFAULT_REDB_KV_TABLE`].
        pub fn open(db_path: impl AsRef<Path>) -> Result<Self, PekvError> {
            let path = db_path.as_ref();
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| {
                    PekvError::Backend(format!(
                        "failed to create redb directory {:?}: {}",
                        parent, e
                    ))
                })?;
            }
            let db = Database::create(path).map_err(|e| {
                PekvError::Backend(format!("failed to open redb at {:?}: {}", path, e))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            Self::from_database(Arc::new(db))
        }

        /// Wrap an existing shared [`redb::Database`] using [`DEFAULT_REDB_KV_TABLE`].
        pub fn from_database(db: Arc<Database>) -> Result<Self, PekvError> {
            Self::from_database_with_table(db, DEFAULT_REDB_KV_TABLE)
        }

        /// Wrap an existing shared [`redb::Database`] using an explicit `table_name`.
        pub fn from_database_with_table(
            db: Arc<Database>,
            table_name: &'static str,
        ) -> Result<Self, PekvError> {
            let table_def: TableDefinition<&str, &[u8]> = TableDefinition::new(table_name);
            let write_txn = db
                .begin_write()
                .map_err(|e| PekvError::Backend(format!("redb begin_write failed: {}", e)))?;
            {
                let _ = write_txn
                    .open_table(table_def)
                    .map_err(|e| PekvError::Backend(format!("redb open_table failed: {}", e)))?;
            }
            write_txn
                .commit()
                .map_err(|e| PekvError::Backend(format!("redb commit failed: {}", e)))?;
            Ok(Self { db, table_name })
        }

        fn table_def(&self) -> TableDefinition<'static, &'static str, &'static [u8]> {
            TableDefinition::new(self.table_name)
        }

        /// Return a shared handle to the underlying [`redb::Database`].
        #[must_use]
        pub fn database(&self) -> &Arc<Database> {
            &self.db
        }
    }

    impl KvBackend for RedbKvBackend {
        fn load_all(&self) -> Result<Vec<(String, Vec<u8>)>, PekvError> {
            let read_txn = self
                .db
                .begin_read()
                .map_err(|e| PekvError::Backend(format!("redb begin_read failed: {}", e)))?;
            let table = read_txn
                .open_table(self.table_def())
                .map_err(|e| PekvError::Backend(format!("redb open_table failed: {}", e)))?;
            let mut items = Vec::new();
            for entry in table
                .iter()
                .map_err(|e| PekvError::Backend(format!("redb iter failed: {}", e)))?
            {
                let (k, v) = entry
                    .map_err(|e| PekvError::Backend(format!("redb iter item failed: {}", e)))?;
                items.push((k.value().to_string(), v.value().to_vec()));
            }
            Ok(items)
        }

        fn get(&self, key: &str) -> Result<Option<Vec<u8>>, PekvError> {
            let read_txn = self
                .db
                .begin_read()
                .map_err(|e| PekvError::Backend(format!("redb begin_read failed: {}", e)))?;
            let table = read_txn
                .open_table(self.table_def())
                .map_err(|e| PekvError::Backend(format!("redb open_table failed: {}", e)))?;
            let guard = table
                .get(key)
                .map_err(|e| PekvError::Backend(format!("redb get failed: {}", e)))?;
            Ok(guard.map(|g| g.value().to_vec()))
        }

        fn put(&self, key: &str, value: &[u8]) -> Result<(), PekvError> {
            let write_txn = self
                .db
                .begin_write()
                .map_err(|e| PekvError::Backend(format!("redb begin_write failed: {}", e)))?;
            {
                let mut table = write_txn
                    .open_table(self.table_def())
                    .map_err(|e| PekvError::Backend(format!("redb open_table failed: {}", e)))?;
                table
                    .insert(key, value)
                    .map_err(|e| PekvError::Backend(format!("redb insert failed: {}", e)))?;
            }
            write_txn
                .commit()
                .map_err(|e| PekvError::Backend(format!("redb commit failed: {}", e)))
        }

        fn put_batch(&self, entries: &[(String, Vec<u8>)]) -> Result<(), PekvError> {
            let write_txn = self
                .db
                .begin_write()
                .map_err(|e| PekvError::Backend(format!("redb begin_write failed: {}", e)))?;
            {
                let mut table = write_txn
                    .open_table(self.table_def())
                    .map_err(|e| PekvError::Backend(format!("redb open_table failed: {}", e)))?;
                for (k, v) in entries {
                    table
                        .insert(k.as_str(), v.as_slice())
                        .map_err(|e| PekvError::Backend(format!("redb insert failed: {}", e)))?;
                }
            }
            write_txn
                .commit()
                .map_err(|e| PekvError::Backend(format!("redb commit failed: {}", e)))
        }

        fn delete(&self, key: &str) -> Result<bool, PekvError> {
            let write_txn = self
                .db
                .begin_write()
                .map_err(|e| PekvError::Backend(format!("redb begin_write failed: {}", e)))?;
            let existed = {
                let mut table = write_txn
                    .open_table(self.table_def())
                    .map_err(|e| PekvError::Backend(format!("redb open_table failed: {}", e)))?;
                table
                    .remove(key)
                    .map_err(|e| PekvError::Backend(format!("redb remove failed: {}", e)))?
                    .is_some()
            };
            write_txn
                .commit()
                .map_err(|e| PekvError::Backend(format!("redb commit failed: {}", e)))?;
            Ok(existed)
        }

        fn delete_batch(&self, keys: &[String]) -> Result<usize, PekvError> {
            let write_txn = self
                .db
                .begin_write()
                .map_err(|e| PekvError::Backend(format!("redb begin_write failed: {}", e)))?;
            let mut deleted = 0usize;
            {
                let mut table = write_txn
                    .open_table(self.table_def())
                    .map_err(|e| PekvError::Backend(format!("redb open_table failed: {}", e)))?;
                for k in keys {
                    if table
                        .remove(k.as_str())
                        .map_err(|e| PekvError::Backend(format!("redb remove failed: {}", e)))?
                        .is_some()
                    {
                        deleted += 1;
                    }
                }
            }
            write_txn
                .commit()
                .map_err(|e| PekvError::Backend(format!("redb commit failed: {}", e)))?;
            Ok(deleted)
        }
    }
}

#[cfg(feature = "redb")]
pub use redb_backend::{DEFAULT_REDB_KV_TABLE, RedbKvBackend};

/// Determines whether a [`NameScope`] should be persisted to [`KvBackend`] by default.
///
/// Scopes matching `<prefix>:<id>:db:...`, `sys:persist:...`, `persist:...`, or `db:...`
/// are persisted, while other scopes (such as `<prefix>:<id>:mem:...`) stay volatile in-memory
/// unless persisted explicitly.
#[must_use]
pub fn is_persistent_scope(scope: &NameScope) -> bool {
    let segs = scope.segments();
    if segs.len() >= 3 && segs[2] == "db" {
        return true;
    }
    if segs.len() >= 2 && segs[0] == "sys" && segs[1] == "persist" {
        return true;
    }
    segs.first().is_some_and(|s| s == "persist" || s == "db")
}

/// Dual-layer KV storage engine combining a lock-striped [`DashMap`] hot cache,
/// global monotonic `Revision`, optimistic CAS updates, and pluggable [`KvBackend`].
pub struct StorageEngine {
    backend: Arc<dyn KvBackend>,
    hot_cache: DashMap<NameScope, KvRecord>,
    revision: AtomicU64,
    write_guard: Mutex<()>,
}

impl std::fmt::Debug for StorageEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageEngine")
            .field("revision", &self.current_revision())
            .field("cached_keys", &self.hot_cache.len())
            .finish_non_exhaustive()
    }
}

impl StorageEngine {
    /// Initialize [`StorageEngine`] by loading all persisted entries from `backend`
    /// into the [`DashMap`] hot cache and setting initial global `Revision`.
    pub fn new(backend: Arc<dyn KvBackend>) -> Result<Self, PekvError> {
        let raw_entries = backend.load_all()?;
        let hot_cache = DashMap::new();
        let mut max_rev = 0u64;

        for (raw_key, bytes) in raw_entries {
            let record: KvRecord = match serde_json::from_slice(&bytes) {
                Ok(rec) => rec,
                Err(e) => {
                    log::warn!(
                        "Skipping corrupt persisted pekv record '{}': {}",
                        raw_key,
                        e
                    );
                    continue;
                }
            };
            max_rev = max_rev.max(record.mod_revision).max(record.create_revision);
            hot_cache.insert(record.scope.clone(), record);
        }

        Ok(Self {
            backend,
            hot_cache,
            revision: AtomicU64::new(max_rev),
            write_guard: Mutex::new(()),
        })
    }

    /// Return a reference to the underlying [`KvBackend`].
    #[must_use]
    pub fn backend(&self) -> &Arc<dyn KvBackend> {
        &self.backend
    }

    /// Return the current monotonic global revision.
    #[must_use]
    pub fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    /// Atomically increment and return the next global revision.
    pub fn allocate_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Look up a cached [`KvRecord`] by exact [`NameScope`].
    #[must_use]
    pub fn get(&self, scope: &NameScope) -> Option<KvRecord> {
        self.hot_cache.get(scope)
    }

    /// Collect all cached [`KvRecord`] entries matching `pattern`, sorted by scope.
    #[must_use]
    pub fn scan(&self, pattern: &ScopePattern) -> Vec<KvRecord> {
        let mut out: Vec<KvRecord> = self
            .hot_cache
            .iter_cloned()
            .into_iter()
            .filter_map(|(scope, rec)| pattern.matches(&scope).then_some(rec))
            .collect();
        out.sort_by(|a, b| a.scope.cmp(&b.scope));
        out
    }

    /// Execute a serialized mutation under `write_guard`, ensuring atomic backend I/O,
    /// `hot_cache` update, and revision progression.
    pub(crate) fn mutate_locked<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&StorageMutationCtx<'_>) -> R,
    {
        let _guard = self.write_guard.lock();
        let ctx = StorageMutationCtx {
            backend: &self.backend,
            hot_cache: &self.hot_cache,
            revision: &self.revision,
        };
        f(&ctx)
    }
}

pub(crate) struct StorageMutationCtx<'a> {
    backend: &'a Arc<dyn KvBackend>,
    hot_cache: &'a DashMap<NameScope, KvRecord>,
    revision: &'a AtomicU64,
}

impl<'a> StorageMutationCtx<'a> {
    pub(crate) fn next_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn put_record(
        &self,
        scope: NameScope,
        value: serde_json::Value,
        expected_mod_revision: Option<u64>,
        lease: Option<LeaseId>,
        persistent: bool,
        updated_at_ms: i64,
    ) -> Result<(KvRecord, Option<KvRecord>), PekvError> {
        let existing = self.hot_cache.get(&scope);

        if let Some(expected) = expected_mod_revision {
            match (&existing, expected) {
                (None, 0) => {}
                (None, exp) => {
                    return Err(PekvError::CasConflict {
                        scope: scope.to_string(),
                        expected: exp,
                        actual: 0,
                    });
                }
                (Some(cur), exp) if cur.mod_revision != exp => {
                    return Err(PekvError::CasConflict {
                        scope: scope.to_string(),
                        expected: exp,
                        actual: cur.mod_revision,
                    });
                }
                (Some(_), _) => {}
            }
        }

        let new_rev = self.revision.load(Ordering::Acquire) + 1;
        let (create_revision, version) = match &existing {
            Some(cur) => (cur.create_revision, cur.version + 1),
            None => (new_rev, 1),
        };

        let next = KvRecord {
            scope: scope.clone(),
            value,
            create_revision,
            mod_revision: new_rev,
            version,
            lease,
            persistent,
            updated_at_ms,
        };

        if persistent {
            let bytes =
                serde_json::to_vec(&next).map_err(|e| PekvError::Serialization(e.to_string()))?;
            self.backend.put(scope.as_str(), &bytes)?;
        } else if existing.as_ref().is_some_and(|cur| cur.persistent) {
            let _ = self.backend.delete(scope.as_str())?;
        }

        self.revision.store(new_rev, Ordering::Release);
        self.hot_cache.insert(scope, next.clone());
        Ok((next, existing))
    }

    pub(crate) fn put_batch_records(
        &self,
        items: Vec<(NameScope, serde_json::Value, bool)>,
        updated_at_ms: i64,
    ) -> Result<Vec<(KvRecord, Option<KvRecord>)>, PekvError> {
        let mut next_rev = self.revision.load(Ordering::Acquire);
        let mut batch_latest: HashMap<NameScope, KvRecord> = HashMap::new();
        let mut persist_puts: HashMap<String, Vec<u8>> = HashMap::new();
        let mut persist_deletes: HashSet<String> = HashSet::new();
        let mut results = Vec::with_capacity(items.len());

        for (scope, value, persistent) in items {
            let existing = batch_latest
                .get(&scope)
                .cloned()
                .or_else(|| self.hot_cache.get(&scope));

            next_rev += 1;
            let (create_revision, version) = match &existing {
                Some(cur) => (cur.create_revision, cur.version + 1),
                None => (next_rev, 1),
            };

            let next = KvRecord {
                scope: scope.clone(),
                value,
                create_revision,
                mod_revision: next_rev,
                version,
                lease: None,
                persistent,
                updated_at_ms,
            };

            if persistent {
                let bytes = serde_json::to_vec(&next)
                    .map_err(|e| PekvError::Serialization(e.to_string()))?;
                persist_deletes.remove(scope.as_str());
                persist_puts.insert(scope.as_str().to_string(), bytes);
            } else if existing.as_ref().is_some_and(|cur| cur.persistent) {
                persist_puts.remove(scope.as_str());
                persist_deletes.insert(scope.as_str().to_string());
            }

            batch_latest.insert(scope, next.clone());
            results.push((next, existing));
        }

        if !persist_puts.is_empty() {
            let pairs: Vec<(String, Vec<u8>)> = persist_puts.into_iter().collect();
            self.backend.put_batch(&pairs)?;
        }
        if !persist_deletes.is_empty() {
            let keys: Vec<String> = persist_deletes.into_iter().collect();
            self.backend.delete_batch(&keys)?;
        }

        self.revision.store(next_rev, Ordering::Release);
        for (next, _) in &results {
            self.hot_cache.insert(next.scope.clone(), next.clone());
        }
        Ok(results)
    }

    pub(crate) fn delete_record(
        &self,
        scope: &NameScope,
    ) -> Result<Option<(KvRecord, u64)>, PekvError> {
        let Some(existing) = self.hot_cache.get(scope) else {
            return Ok(None);
        };
        if existing.persistent {
            self.backend.delete(scope.as_str())?;
        }
        let rev = self.next_revision();
        self.hot_cache.remove(scope);
        Ok(Some((existing, rev)))
    }

    pub(crate) fn scan(&self, pattern: &ScopePattern) -> Vec<KvRecord> {
        let mut out: Vec<KvRecord> = self
            .hot_cache
            .iter_cloned()
            .into_iter()
            .filter_map(|(scope, rec)| pattern.matches(&scope).then_some(rec))
            .collect();
        out.sort_by(|a, b| a.scope.cmp(&b.scope));
        out
    }

    pub(crate) fn delete_matching(
        &self,
        scopes: &[NameScope],
    ) -> Result<Vec<(KvRecord, u64)>, PekvError> {
        let mut persist_keys = Vec::new();
        let mut existing_records = Vec::new();
        for s in scopes {
            if let Some(rec) = self.hot_cache.get(s) {
                if rec.persistent {
                    persist_keys.push(s.as_str().to_string());
                }
                existing_records.push(rec);
            }
        }
        if !persist_keys.is_empty() {
            self.backend.delete_batch(&persist_keys)?;
        }
        let mut removed = Vec::with_capacity(existing_records.len());
        for rec in existing_records {
            self.hot_cache.remove(&rec.scope);
            let rev = self.next_revision();
            removed.push((rec, rev));
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dashmap_and_memory_cas() {
        let map = DashMap::new();
        map.insert("a".to_string(), 1);
        map.insert("b".to_string(), 2);
        assert_eq!(map.get(&"a".to_string()), Some(1));
        assert_eq!(map.len(), 2);

        let backend = Arc::new(MemoryKvBackend::new());
        let engine = StorageEngine::new(backend).unwrap();
        let scope = NameScope::parse("ns:app:db:kv:k1").unwrap();

        let (rec1, _) = engine
            .mutate_locked(|ctx| {
                ctx.put_record(
                    scope.clone(),
                    serde_json::json!({"v": 1}),
                    Some(0),
                    None,
                    true,
                    100,
                )
            })
            .unwrap();
        assert_eq!(rec1.mod_revision, 1);

        let cas_err = engine
            .mutate_locked(|ctx| {
                ctx.put_record(
                    scope.clone(),
                    serde_json::json!({"v": 2}),
                    Some(0),
                    None,
                    true,
                    101,
                )
            })
            .unwrap_err();
        assert!(matches!(cas_err, PekvError::CasConflict { .. }));

        let (rec2, _) = engine
            .mutate_locked(|ctx| {
                ctx.put_record(
                    scope.clone(),
                    serde_json::json!({"v": 2}),
                    Some(1),
                    None,
                    true,
                    102,
                )
            })
            .unwrap();
        assert_eq!(rec2.mod_revision, 2);
        assert_eq!(
            engine.get(&scope).unwrap().value,
            serde_json::json!({"v": 2})
        );
    }

    #[cfg(feature = "redb")]
    #[test]
    fn test_dashmap_and_redb_persistence_and_cas() {
        let map = DashMap::new();
        map.insert("a".to_string(), 1);
        map.insert("b".to_string(), 2);
        assert_eq!(map.get(&"a".to_string()), Some(1));
        assert_eq!(map.len(), 2);

        let dir = std::env::temp_dir().join(format!("pekv_storage_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("test.redb");

        {
            let backend = Arc::new(RedbKvBackend::open(&db_path).unwrap());
            let engine = StorageEngine::new(backend).unwrap();
            let scope = NameScope::parse("ns:app:db:kv:k1").unwrap();

            // Create via CAS expected=0
            let (rec1, _) = engine
                .mutate_locked(|ctx| {
                    ctx.put_record(
                        scope.clone(),
                        serde_json::json!({"v": 1}),
                        Some(0),
                        None,
                        true,
                        100,
                    )
                })
                .unwrap();
            assert_eq!(rec1.create_revision, 1);
            assert_eq!(rec1.mod_revision, 1);
            assert_eq!(rec1.version, 1);

            // Stale CAS fails
            let cas_err = engine
                .mutate_locked(|ctx| {
                    ctx.put_record(
                        scope.clone(),
                        serde_json::json!({"v": 2}),
                        Some(0),
                        None,
                        true,
                        101,
                    )
                })
                .unwrap_err();
            assert_eq!(
                cas_err,
                PekvError::CasConflict {
                    scope: scope.to_string(),
                    expected: 0,
                    actual: 1
                }
            );

            // Matching CAS succeeds
            let (rec2, _) = engine
                .mutate_locked(|ctx| {
                    ctx.put_record(scope, serde_json::json!({"v": 2}), Some(1), None, true, 102)
                })
                .unwrap();
            assert_eq!(rec2.create_revision, 1);
            assert_eq!(rec2.mod_revision, 2);
            assert_eq!(rec2.version, 2);
        }

        // Reopen redb and confirm hot cache + revision restored
        let backend2 = Arc::new(RedbKvBackend::open(&db_path).unwrap());
        let engine2 = StorageEngine::new(backend2).unwrap();
        assert_eq!(engine2.current_revision(), 2);
        let scope = NameScope::parse("ns:app:db:kv:k1").unwrap();
        let loaded = engine2.get(&scope).unwrap();
        assert_eq!(loaded.value, serde_json::json!({"v": 2}));
        assert_eq!(loaded.mod_revision, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
