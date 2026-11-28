//! Protocol-agnostic hierarchical KV storage, ACL permission engine, lease lifecycle,
//! and revision-based watch bus.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

/// Hierarchical caller, action, and rule-based ACL evaluation.
pub mod acl;
/// Structured error types returned across `pekv`.
pub mod error;
/// Ephemeral lease lifecycle management and TTL expiration tracking.
pub mod lease;
/// Colon-delimited scope paths, wildcard patterns, and trie matching.
pub mod scope;
/// Dual-layer storage engine (hot cache + pluggable persistent backends).
pub mod storage;
/// Revision-indexed ring-buffer replay and reactive broadcast hub.
pub mod watch;

pub use acl::{
    AclDecision, AclDecisionReason, AclEngine, AclRule, AclSnapshot, CallerId, RuleEffect,
    ScopeAction, SecurityMode,
};
pub use error::PekvError;
pub use lease::{LeaseGrant, LeaseId, LeaseManager};
#[cfg(feature = "redb")]
#[cfg_attr(docsrs, doc(cfg(feature = "redb")))]
pub use redb;
pub use scope::{
    NameScope, PatternSegment, ScopePattern, ScopeTrie, decode_segment, encode_segment,
};
pub use storage::{
    BatchWriteOp, KvBackend, KvRecord, MemoryKvBackend, PersistenceMode, ScanPage, StorageEngine,
    StorageLimits, is_persistent_scope,
};
#[cfg(feature = "redb")]
#[cfg_attr(docsrs, doc(cfg(feature = "redb")))]
pub use storage::{DEFAULT_REDB_KV_TABLE, RedbKvBackend};
pub use watch::{
    DEFAULT_WATCH_HISTORY_CAPACITY, WatchEvent, WatchEventKind, WatchHub, WatchSubscription,
};

use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(feature = "redb")]
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Configuration options controlling [`PekvEngine`] capacity bounds, watch buffering,
/// and default ACL scope prefixes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EngineConfig {
    /// Optional per-entry maximum serialized JSON value byte length (`None` = unlimited).
    pub max_value_bytes: Option<usize>,
    /// Optional global maximum number of distinct keys held in [`StorageEngine`] (`None` = unlimited).
    pub max_keys: Option<usize>,
    /// Maximum number of historical events retained in [`WatchHub`] for replay and lag recovery.
    pub watch_history_capacity: usize,
    /// Per-subscriber channel buffer capacity in [`WatchHub`].
    pub watch_channel_capacity: usize,
    /// Top-level prefixes granting implicit self-ownership when `scope` starts with `<prefix>:<client_id>`.
    pub owner_prefixes: Vec<String>,
    /// Top-level prefixes readable and watchable across clients when operating in [`SecurityMode::Scoped`].
    pub public_read_prefixes: Vec<String>,
}

impl EngineConfig {
    /// Construct a default [`EngineConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the optional per-entry serialized JSON byte limit.
    #[must_use]
    pub fn with_max_value_bytes(mut self, limit: Option<usize>) -> Self {
        self.max_value_bytes = limit;
        self
    }

    /// Set the optional global maximum number of distinct keys cached in [`StorageEngine`].
    #[must_use]
    pub fn with_max_keys(mut self, limit: Option<usize>) -> Self {
        self.max_keys = limit;
        self
    }

    /// Set the bounded historical ring-buffer capacity in [`WatchHub`].
    #[must_use]
    pub fn with_watch_history_capacity(mut self, capacity: usize) -> Self {
        self.watch_history_capacity = capacity;
        self
    }

    /// Set the per-subscriber channel buffer capacity in [`WatchHub`].
    #[must_use]
    pub fn with_watch_channel_capacity(mut self, capacity: usize) -> Self {
        self.watch_channel_capacity = capacity;
        self
    }

    /// Override the top-level prefixes granting implicit self-ownership (`<prefix>:<client_id>`).
    #[must_use]
    pub fn with_owner_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.owner_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }

    /// Override the top-level prefixes readable and watchable across clients in [`SecurityMode::Scoped`].
    #[must_use]
    pub fn with_public_read_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.public_read_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_value_bytes: None,
            max_keys: None,
            watch_history_capacity: DEFAULT_WATCH_HISTORY_CAPACITY,
            watch_channel_capacity: 1024,
            owner_prefixes: vec!["ns".to_string(), "shared".to_string()],
            public_read_prefixes: vec!["shared".to_string()],
        }
    }
}

/// Unified protocol-agnostic state kernel combining hierarchical [`NameScope`] addressing,
/// [`AclEngine`] permission enforcement, [`StorageEngine`] dual-layer storage + CAS,
/// [`LeaseManager`] ephemeral lifecycles, and [`WatchHub`] revision-indexed subscriptions.
#[derive(Debug)]
pub struct PekvEngine {
    config: EngineConfig,
    acl: Arc<AclEngine>,
    storage: Arc<StorageEngine>,
    leases: Arc<LeaseManager>,
    watch: Arc<WatchHub>,
}

impl PekvEngine {
    /// Construct an engine using default [`EngineConfig`], the provided [`KvBackend`], and [`SecurityMode`].
    pub fn new(
        backend: Arc<dyn KvBackend>,
        security_mode: SecurityMode,
    ) -> Result<Self, PekvError> {
        Self::with_config(backend, security_mode, EngineConfig::default())
    }

    /// Construct an engine using an explicit [`EngineConfig`], [`KvBackend`], and [`SecurityMode`].
    pub fn with_config(
        backend: Arc<dyn KvBackend>,
        security_mode: SecurityMode,
        config: EngineConfig,
    ) -> Result<Self, PekvError> {
        let limits = StorageLimits {
            max_value_bytes: config.max_value_bytes,
            max_keys: config.max_keys,
        };
        let storage = Arc::new(StorageEngine::with_limits(backend, limits)?);
        let acl = Arc::new(AclEngine::new(security_mode));
        acl.set_owner_prefixes(config.owner_prefixes.iter().cloned());
        acl.set_public_read_prefixes(config.public_read_prefixes.iter().cloned());
        let watch = Arc::new(WatchHub::new(
            config.watch_history_capacity,
            config.watch_channel_capacity,
        ));
        Ok(Self {
            config,
            acl,
            storage,
            leases: Arc::new(LeaseManager::new()),
            watch,
        })
    }

    /// Construct a pure in-memory engine backed by [`MemoryKvBackend`].
    #[must_use]
    pub fn in_memory(security_mode: SecurityMode) -> Self {
        Self::in_memory_with_config(security_mode, EngineConfig::default())
    }

    /// Construct a pure in-memory engine with explicit [`EngineConfig`].
    #[must_use]
    pub fn in_memory_with_config(security_mode: SecurityMode, config: EngineConfig) -> Self {
        let backend = Arc::new(MemoryKvBackend::new());
        Self::with_config(backend, security_mode, config)
            .expect("MemoryKvBackend initialization cannot fail")
    }

    /// Open a persistent `redb` database at `db_path` and wrap it in [`PekvEngine`].
    #[cfg(feature = "redb")]
    #[cfg_attr(docsrs, doc(cfg(feature = "redb")))]
    pub fn open_redb(
        db_path: impl AsRef<Path>,
        security_mode: SecurityMode,
    ) -> Result<Self, PekvError> {
        Self::open_redb_with_config(db_path, security_mode, EngineConfig::default())
    }

    /// Open a persistent `redb` database at `db_path` with explicit [`EngineConfig`].
    #[cfg(feature = "redb")]
    #[cfg_attr(docsrs, doc(cfg(feature = "redb")))]
    pub fn open_redb_with_config(
        db_path: impl AsRef<Path>,
        security_mode: SecurityMode,
        config: EngineConfig,
    ) -> Result<Self, PekvError> {
        let backend = Arc::new(RedbKvBackend::open(db_path)?);
        Self::with_config(backend, security_mode, config)
    }

    /// Wrap an existing shared `redb::Database` inside [`PekvEngine`].
    #[cfg(feature = "redb")]
    #[cfg_attr(docsrs, doc(cfg(feature = "redb")))]
    pub fn from_redb(
        db: Arc<redb::Database>,
        security_mode: SecurityMode,
    ) -> Result<Self, PekvError> {
        Self::from_redb_with_config(db, security_mode, EngineConfig::default())
    }

    /// Wrap an existing shared `redb::Database` inside [`PekvEngine`] with explicit [`EngineConfig`].
    #[cfg(feature = "redb")]
    #[cfg_attr(docsrs, doc(cfg(feature = "redb")))]
    pub fn from_redb_with_config(
        db: Arc<redb::Database>,
        security_mode: SecurityMode,
        config: EngineConfig,
    ) -> Result<Self, PekvError> {
        let backend = Arc::new(RedbKvBackend::from_database(db)?);
        Self::with_config(backend, security_mode, config)
    }

    /// Return the engine configuration.
    #[must_use]
    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Return the ACL engine handle.
    #[must_use]
    pub fn acl(&self) -> &Arc<AclEngine> {
        &self.acl
    }

    /// Return the dual-layer storage engine handle.
    #[must_use]
    pub fn storage(&self) -> &Arc<StorageEngine> {
        &self.storage
    }

    /// Return the lease manager handle.
    #[must_use]
    pub fn leases(&self) -> &Arc<LeaseManager> {
        &self.leases
    }

    /// Return the reactive watch hub handle.
    #[must_use]
    pub fn watch_hub(&self) -> &Arc<WatchHub> {
        &self.watch
    }

    /// Return the current global monotonic revision.
    #[must_use]
    pub fn current_revision(&self) -> u64 {
        self.storage.current_revision()
    }

    /// Read a single key after checking [`ScopeAction::Read`].
    pub fn get(&self, caller: &CallerId, scope: &NameScope) -> Result<Option<KvRecord>, PekvError> {
        self.acl.check_access(caller, scope, ScopeAction::Read)?;
        self.reap_expired_leases();
        Ok(self.storage.get(scope))
    }

    /// Read and deserialize a typed value from `scope` after checking [`ScopeAction::Read`].
    pub fn get_as<T: DeserializeOwned>(
        &self,
        caller: &CallerId,
        scope: &NameScope,
    ) -> Result<Option<T>, PekvError> {
        let Some(rec) = self.get(caller, scope)? else {
            return Ok(None);
        };
        serde_json::from_value(rec.value)
            .map(Some)
            .map_err(|e| PekvError::Serialization(e.to_string()))
    }

    /// Scan all records matching `pattern` that are readable by `caller`.
    pub fn scan(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
    ) -> Result<Vec<KvRecord>, PekvError> {
        self.acl
            .check_pattern_access(caller, pattern, ScopeAction::Read)?;
        self.reap_expired_leases();
        let records = self.storage.scan(pattern);
        Ok(records
            .into_iter()
            .filter(|rec| {
                self.acl
                    .check_access(caller, &rec.scope, ScopeAction::Read)
                    .is_ok()
            })
            .collect())
    }

    /// Collect sorted [`NameScope`] keys matching `pattern` that are readable by `caller`
    /// without cloning stored values.
    pub fn scan_keys(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
    ) -> Result<Vec<NameScope>, PekvError> {
        self.acl
            .check_pattern_access(caller, pattern, ScopeAction::Read)?;
        self.reap_expired_leases();
        let keys = self.storage.scan_keys(pattern);
        Ok(keys
            .into_iter()
            .filter(|scope| {
                self.acl
                    .check_access(caller, scope, ScopeAction::Read)
                    .is_ok()
            })
            .collect())
    }

    /// Count records matching `pattern` that are readable by `caller` without cloning values.
    pub fn count(&self, caller: &CallerId, pattern: &ScopePattern) -> Result<usize, PekvError> {
        self.acl
            .check_pattern_access(caller, pattern, ScopeAction::Read)?;
        self.reap_expired_leases();
        if matches!(caller, CallerId::System) {
            return Ok(self.storage.count(pattern));
        }
        Ok(self.scan_keys(caller, pattern)?.len())
    }

    /// Capture a linearizable scan together with the exact global `Revision` at snapshot time,
    /// eliminating the List-Watch empty-scan race condition.
    pub fn scan_with_revision(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
    ) -> Result<(Vec<KvRecord>, u64), PekvError> {
        self.acl
            .check_pattern_access(caller, pattern, ScopeAction::Read)?;
        self.reap_expired_leases();
        Ok(self.storage.read_snapshot(|ctx| {
            let rev = ctx.revision();
            let records = ctx
                .scan(pattern)
                .into_iter()
                .filter(|rec| {
                    self.acl
                        .check_access(caller, &rec.scope, ScopeAction::Read)
                        .is_ok()
                })
                .collect();
            (records, rev)
        }))
    }

    /// Fetch a cursor-paginated slice of readable records matching `pattern` starting strictly
    /// after `after` (up to `limit` records), paired with the linearizable snapshot `revision`.
    pub fn scan_page(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
        after: Option<&NameScope>,
        limit: usize,
    ) -> Result<ScanPage, PekvError> {
        self.acl
            .check_pattern_access(caller, pattern, ScopeAction::Read)?;
        self.reap_expired_leases();
        Ok(self.storage.read_snapshot(|ctx| {
            ctx.scan_page(
                pattern,
                |scope| {
                    self.acl
                        .check_access(caller, scope, ScopeAction::Read)
                        .is_ok()
                },
                after,
                limit,
            )
        }))
    }

    /// Write a persistent or in-memory value (preserving existing `persistent` flag on overwrites,
    /// or inferring via [`is_persistent_scope`] on new keys).
    pub fn put(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(caller, scope, value, None, None, PersistenceMode::Auto)
    }

    /// Serialize `value` to JSON and write it via [`PekvEngine::put`].
    pub fn put_typed<T: Serialize>(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: &T,
    ) -> Result<KvRecord, PekvError> {
        let json_val =
            serde_json::to_value(value).map_err(|e| PekvError::Serialization(e.to_string()))?;
        self.put(caller, scope, json_val)
    }

    /// Write a persistent value to both hot cache and [`KvBackend`] regardless of scope prefix.
    pub fn put_persistent(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(
            caller,
            scope,
            value,
            None,
            None,
            PersistenceMode::Persistent,
        )
    }

    /// Write an ephemeral value kept in the hot cache only (deleting any prior persisted record).
    pub fn put_volatile(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(caller, scope, value, None, None, PersistenceMode::Volatile)
    }

    /// Atomically validate ACLs for all entries and commit them as a single batch.
    pub fn put_batch(
        &self,
        caller: &CallerId,
        entries: Vec<(NameScope, serde_json::Value)>,
    ) -> Result<Vec<KvRecord>, PekvError> {
        let ops = entries
            .into_iter()
            .map(|(scope, value)| BatchWriteOp::put(scope, value))
            .collect();
        self.compare_and_swap_batch(caller, ops)
    }

    /// Atomically validate ACLs, limits, and per-entry optimistic CAS conditions (`expected_mod_revision`)
    /// across multiple keys, committing persisted updates in a single backend batch and emitting
    /// ordered watch events while holding the mutation guard.
    pub fn compare_and_swap_batch(
        &self,
        caller: &CallerId,
        ops: Vec<BatchWriteOp>,
    ) -> Result<Vec<KvRecord>, PekvError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        for op in &ops {
            self.acl
                .check_access(caller, &op.scope, ScopeAction::Write)?;
        }
        self.reap_expired_leases();

        let now_ms = now_unix_ms();
        self.storage.mutate_locked(|ctx| {
            let results = ctx.put_batch_records(ops, now_ms)?;
            let mut out = Vec::with_capacity(results.len());
            for (next, prev) in results {
                if let Some(prev_rec) = &prev
                    && let Some(prev_lease) = prev_rec.lease
                {
                    self.leases.detach_key(prev_lease, &next.scope);
                }
                self.watch.emit(WatchEvent {
                    revision: next.mod_revision,
                    kind: WatchEventKind::Put,
                    scope: next.scope.clone(),
                    value: Some(next.value.clone()),
                    prev_value: prev.map(|p| p.value),
                    mod_revision: next.mod_revision,
                    lease: None,
                    caller: caller.clone(),
                    timestamp_ms: now_ms,
                });
                out.push(next);
            }
            Ok(out)
        })
    }

    /// Write an ephemeral value attached to `lease_id`.
    ///
    /// Returns [`PekvError::LeaseConflict`] if `scope` is a persistent scope (`is_persistent_scope`)
    /// or currently holds an existing persistent record, and [`PekvError::AccessDenied`] if `lease_id`
    /// is owned by another client.
    pub fn put_with_lease(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
        lease_id: LeaseId,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(
            caller,
            scope,
            value,
            None,
            Some(lease_id),
            PersistenceMode::Volatile,
        )
    }

    /// Atomically compare `mod_revision` (use `Some(0)` to assert key absence) and update `scope`,
    /// preserving any existing key persistence via [`PersistenceMode::Auto`].
    pub fn compare_and_swap(
        &self,
        caller: &CallerId,
        scope: NameScope,
        expected_mod_revision: Option<u64>,
        new_value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(
            caller,
            scope,
            new_value,
            expected_mod_revision,
            None,
            PersistenceMode::Auto,
        )
    }

    fn put_inner(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
        expected_mod_revision: Option<u64>,
        lease: Option<LeaseId>,
        persistence: PersistenceMode,
    ) -> Result<KvRecord, PekvError> {
        self.acl.check_access(caller, &scope, ScopeAction::Write)?;
        self.reap_expired_leases();

        let now_ms = now_unix_ms();
        self.storage.mutate_locked(|ctx| {
            if let Some(lid) = lease {
                if is_persistent_scope(&scope)
                    || self.storage.get(&scope).is_some_and(|cur| cur.persistent)
                {
                    return Err(PekvError::LeaseConflict {
                        scope: scope.to_string(),
                        reason:
                            "persistent scopes or existing persistent keys cannot be bound to a lease"
                                .to_string(),
                    });
                }
                self.leases.attach_key(caller, lid, scope.clone())?;
            }

            let put_res = ctx.put_record(
                scope.clone(),
                value,
                expected_mod_revision,
                lease,
                persistence,
                now_ms,
            );
            match put_res {
                Ok((next, prev)) => {
                    if let Some(prev_rec) = &prev
                        && let Some(prev_lease) = prev_rec.lease
                        && Some(prev_lease) != lease
                    {
                        self.leases.detach_key(prev_lease, &scope);
                    }
                    self.watch.emit(WatchEvent {
                        revision: next.mod_revision,
                        kind: WatchEventKind::Put,
                        scope: next.scope.clone(),
                        value: Some(next.value.clone()),
                        prev_value: prev.map(|p| p.value),
                        mod_revision: next.mod_revision,
                        lease: next.lease,
                        caller: caller.clone(),
                        timestamp_ms: now_ms,
                    });
                    Ok(next)
                }
                Err(e) => {
                    if let Some(lid) = lease {
                        self.leases.detach_key(lid, &scope);
                    }
                    Err(e)
                }
            }
        })
    }

    /// Delete a single key after checking [`ScopeAction::Write`].
    pub fn delete(
        &self,
        caller: &CallerId,
        scope: &NameScope,
    ) -> Result<Option<KvRecord>, PekvError> {
        self.acl.check_access(caller, scope, ScopeAction::Write)?;
        self.reap_expired_leases();
        let now_ms = now_unix_ms();
        self.storage.mutate_locked(|ctx| {
            let Some((prev, rev)) = ctx.delete_record(scope)? else {
                return Ok(None);
            };
            if let Some(lid) = prev.lease {
                self.leases.detach_key(lid, scope);
            }
            self.watch.emit(WatchEvent {
                revision: rev,
                kind: WatchEventKind::Delete,
                scope: prev.scope.clone(),
                value: None,
                prev_value: Some(prev.value.clone()),
                mod_revision: rev,
                lease: prev.lease,
                caller: caller.clone(),
                timestamp_ms: now_ms,
            });
            Ok(Some(prev))
        })
    }

    /// Atomically delete all keys matching `pattern` for which `caller` holds [`ScopeAction::Write`],
    /// using [`KvBackend::delete_batch`] and emitting [`WatchEventKind::Delete`] in sorted scope order.
    pub fn delete_matching(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
    ) -> Result<Vec<KvRecord>, PekvError> {
        self.acl
            .check_pattern_access(caller, pattern, ScopeAction::Write)?;
        self.reap_expired_leases();
        let now_ms = now_unix_ms();
        self.storage.mutate_locked(|ctx| {
            let candidates = ctx.scan(pattern);
            let mut authorized_scopes: Vec<NameScope> = candidates
                .into_iter()
                .filter(|r| {
                    self.acl
                        .check_access(caller, &r.scope, ScopeAction::Write)
                        .is_ok()
                })
                .map(|r| r.scope)
                .collect();
            authorized_scopes.sort();
            let removed = ctx.delete_matching(&authorized_scopes)?;

            let mut out = Vec::with_capacity(removed.len());
            for (prev, rev) in removed {
                if let Some(lid) = prev.lease {
                    self.leases.detach_key(lid, &prev.scope);
                }
                self.watch.emit(WatchEvent {
                    revision: rev,
                    kind: WatchEventKind::Delete,
                    scope: prev.scope.clone(),
                    value: None,
                    prev_value: Some(prev.value.clone()),
                    mod_revision: rev,
                    lease: prev.lease,
                    caller: caller.clone(),
                    timestamp_ms: now_ms,
                });
                out.push(prev);
            }
            Ok(out)
        })
    }

    /// Publish an ephemeral pub/sub payload to `scope` (requiring [`ScopeAction::Write`]),
    /// atomically advancing the global `Revision` and notifying matching [`WatchHub`] subscribers.
    pub fn publish(
        &self,
        caller: &CallerId,
        scope: NameScope,
        payload: serde_json::Value,
    ) -> Result<u64, PekvError> {
        self.acl.check_access(caller, &scope, ScopeAction::Write)?;
        let now_ms = now_unix_ms();
        Ok(self.storage.mutate_locked(|ctx| {
            let rev = ctx.next_revision();
            self.watch.emit(WatchEvent {
                revision: rev,
                kind: WatchEventKind::Publish,
                scope,
                value: Some(payload),
                prev_value: None,
                mod_revision: rev,
                lease: None,
                caller: caller.clone(),
                timestamp_ms: now_ms,
            });
            rev
        }))
    }

    /// Persist the current [`AclSnapshot`] at `sys:persist:acl`.
    pub fn save_acl_snapshot(&self) -> Result<KvRecord, PekvError> {
        let snap = self.acl.export_snapshot();
        let val =
            serde_json::to_value(&snap).map_err(|e| PekvError::Serialization(e.to_string()))?;
        let scope = NameScope::parse("sys:persist:acl")?;
        self.put_persistent(&CallerId::System, scope, val)
    }

    /// Load and restore any persisted [`AclSnapshot`] stored at `sys:persist:acl`.
    pub fn load_acl_snapshot(&self) -> Result<Option<AclSnapshot>, PekvError> {
        let scope = NameScope::parse("sys:persist:acl")?;
        let Some(snap) = self.get_as::<AclSnapshot>(&CallerId::System, &scope)? else {
            return Ok(None);
        };
        self.acl.restore_snapshot(snap.clone());
        Ok(Some(snap))
    }

    /// Grant a new lease owned by `caller` with duration `ttl`.
    #[must_use]
    pub fn grant_lease(&self, caller: &CallerId, ttl: Duration) -> LeaseGrant {
        self.leases.grant_lease(caller.clone(), ttl)
    }

    /// Extend an active lease's TTL after verifying lease ownership.
    pub fn keep_alive_lease(
        &self,
        caller: &CallerId,
        lease_id: LeaseId,
    ) -> Result<LeaseGrant, PekvError> {
        match self.leases.keep_alive(caller, lease_id) {
            Ok(grant) => Ok(grant),
            Err(PekvError::LeaseNotFound { .. }) => {
                self.reap_expired_leases();
                Err(PekvError::LeaseNotFound {
                    lease_id: lease_id.0,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Revoke `lease_id` after verifying lease ownership and [`ScopeAction::Write`] ACLs on all
    /// bound keys, immediately deleting all bound ephemeral keys and emitting `Delete` events.
    pub fn revoke_lease(
        &self,
        caller: &CallerId,
        lease_id: LeaseId,
    ) -> Result<Vec<NameScope>, PekvError> {
        self.reap_expired_leases();
        let now_ms = now_unix_ms();
        self.storage.mutate_locked(|ctx| {
            let (owner, scopes) = self.leases.inspect_active(lease_id, Instant::now())?;
            if !matches!(caller, CallerId::System) {
                if &owner != caller {
                    return Err(PekvError::AccessDenied {
                        caller: caller.to_string(),
                        action: ScopeAction::Write.to_string(),
                        scope: format!("lease:{}", lease_id),
                    });
                }
                for scope in &scopes {
                    self.acl.check_access(caller, scope, ScopeAction::Write)?;
                }
            }
            let scopes = self.leases.revoke_lease(lease_id)?;
            let removed = ctx.delete_matching(&scopes)?;
            let mut deleted_scopes = Vec::with_capacity(removed.len());
            for (prev, rev) in removed {
                deleted_scopes.push(prev.scope.clone());
                self.watch.emit(WatchEvent {
                    revision: rev,
                    kind: WatchEventKind::Delete,
                    scope: prev.scope,
                    value: None,
                    prev_value: Some(prev.value),
                    mod_revision: rev,
                    lease: Some(lease_id),
                    caller: caller.clone(),
                    timestamp_ms: now_ms,
                });
            }
            Ok(deleted_scopes)
        })
    }

    /// Reap all expired leases, cascade-deleting their ephemeral keys and emitting `Delete` events.
    pub fn reap_expired_leases(&self) -> Vec<NameScope> {
        if !self.leases.has_expired(Instant::now()) {
            return Vec::new();
        }
        self.storage.mutate_locked(|ctx| {
            let expired = self.leases.collect_expired(Instant::now());
            if expired.is_empty() {
                return Vec::new();
            }
            let now_ms = now_unix_ms();
            let mut all_deleted = Vec::new();
            for (lease_id, scopes) in expired {
                if scopes.is_empty() {
                    continue;
                }
                if let Ok(removed) = ctx.delete_matching(&scopes) {
                    for (prev, rev) in removed {
                        all_deleted.push(prev.scope.clone());
                        self.watch.emit(WatchEvent {
                            revision: rev,
                            kind: WatchEventKind::Delete,
                            scope: prev.scope,
                            value: None,
                            prev_value: Some(prev.value),
                            mod_revision: rev,
                            lease: Some(lease_id),
                            caller: CallerId::System,
                            timestamp_ms: now_ms,
                        });
                    }
                }
            }
            all_deleted
        })
    }

    /// Spawn a background Tokio task periodically reaping expired leases until `cancel` fires.
    pub fn spawn_lease_reaper(
        self: &Arc<Self>,
        interval: Duration,
        cancel: CancellationToken,
    ) -> JoinHandle<()> {
        let engine = Arc::clone(self);
        let period = interval.max(Duration::from_millis(10));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        engine.reap_expired_leases();
                    }
                }
            }
        })
    }

    /// Subscribe to reactive events matching `pattern`, optionally replaying from `start_revision`.
    pub fn watch(
        &self,
        caller: &CallerId,
        pattern: ScopePattern,
        start_revision: Option<u64>,
    ) -> Result<WatchSubscription, PekvError> {
        self.watch.watch(
            Arc::clone(&self.acl),
            caller.clone(),
            pattern,
            start_revision,
        )
    }

    async fn run_write_async<F, R>(self: &Arc<Self>, f: F) -> Result<R, PekvError>
    where
        F: FnOnce(&PekvEngine) -> Result<R, PekvError> + Send + 'static,
        R: Send + 'static,
    {
        if self.storage.backend().is_blocking() {
            let engine = Arc::clone(self);
            tokio::task::spawn_blocking(move || f(&engine))
                .await
                .map_err(|e| PekvError::Backend(format!("blocking write task failed: {}", e)))?
        } else {
            f(self)
        }
    }

    /// Async wrapper for [`PekvEngine::put`] that automatically offloads blocking backends
    /// (`KvBackend::is_blocking() == true`) via `tokio::task::spawn_blocking`.
    pub async fn put_async(
        self: &Arc<Self>,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        let caller = caller.clone();
        self.run_write_async(move |eng| eng.put(&caller, scope, value))
            .await
    }

    /// Async wrapper for [`PekvEngine::put_persistent`].
    pub async fn put_persistent_async(
        self: &Arc<Self>,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        let caller = caller.clone();
        self.run_write_async(move |eng| eng.put_persistent(&caller, scope, value))
            .await
    }

    /// Async wrapper for [`PekvEngine::put_volatile`].
    pub async fn put_volatile_async(
        self: &Arc<Self>,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        let caller = caller.clone();
        self.run_write_async(move |eng| eng.put_volatile(&caller, scope, value))
            .await
    }

    /// Async wrapper for [`PekvEngine::put_batch`].
    pub async fn put_batch_async(
        self: &Arc<Self>,
        caller: &CallerId,
        entries: Vec<(NameScope, serde_json::Value)>,
    ) -> Result<Vec<KvRecord>, PekvError> {
        let caller = caller.clone();
        self.run_write_async(move |eng| eng.put_batch(&caller, entries))
            .await
    }

    /// Async wrapper for [`PekvEngine::compare_and_swap`].
    pub async fn compare_and_swap_async(
        self: &Arc<Self>,
        caller: &CallerId,
        scope: NameScope,
        expected_mod_revision: Option<u64>,
        new_value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        let caller = caller.clone();
        self.run_write_async(move |eng| {
            eng.compare_and_swap(&caller, scope, expected_mod_revision, new_value)
        })
        .await
    }

    /// Async wrapper for [`PekvEngine::compare_and_swap_batch`].
    pub async fn compare_and_swap_batch_async(
        self: &Arc<Self>,
        caller: &CallerId,
        ops: Vec<BatchWriteOp>,
    ) -> Result<Vec<KvRecord>, PekvError> {
        let caller = caller.clone();
        self.run_write_async(move |eng| eng.compare_and_swap_batch(&caller, ops))
            .await
    }

    /// Async wrapper for [`PekvEngine::delete`].
    pub async fn delete_async(
        self: &Arc<Self>,
        caller: &CallerId,
        scope: &NameScope,
    ) -> Result<Option<KvRecord>, PekvError> {
        let caller = caller.clone();
        let scope = scope.clone();
        self.run_write_async(move |eng| eng.delete(&caller, &scope))
            .await
    }

    /// Async wrapper for [`PekvEngine::delete_matching`].
    pub async fn delete_matching_async(
        self: &Arc<Self>,
        caller: &CallerId,
        pattern: &ScopePattern,
    ) -> Result<Vec<KvRecord>, PekvError> {
        let caller = caller.clone();
        let pattern = pattern.clone();
        self.run_write_async(move |eng| eng.delete_matching(&caller, &pattern))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use serde_json::json;

    #[tokio::test]
    async fn test_engine_cas_acl_watch_replay_and_lease_expiration() {
        let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Strict));
        let sys = CallerId::system();
        let alice = CallerId::client("alice");
        let bob = CallerId::client("bob");

        // 1. Strict mode blocks bob reading/watching alice until granted
        let score_scope = NameScope::parse("ns:alice:db:scores:u1").unwrap();
        let watch_pat = ScopePattern::parse("ns:alice:db:scores:*").unwrap();

        engine.put(&alice, score_scope.clone(), json!(10)).unwrap();
        assert!(matches!(
            engine.get(&bob, &score_scope),
            Err(PekvError::AccessDenied { .. })
        ));
        assert!(matches!(
            engine.watch(&bob, watch_pat.clone(), Some(1)),
            Err(PekvError::AccessDenied { .. })
        ));

        // Grant Read + Watch to bob on scores:*
        engine.acl().upsert_rule(AclRule::allow(
            Some(bob.clone()),
            watch_pat.clone(),
            vec![ScopeAction::Read, ScopeAction::Watch],
        ));
        assert_eq!(
            engine.get(&bob, &score_scope).unwrap().unwrap().value,
            json!(10)
        );
        // Write is still denied for bob
        assert!(matches!(
            engine.put(&bob, score_scope.clone(), json!(999)),
            Err(PekvError::AccessDenied { .. })
        ));

        // 2. CAS optimistic lock by alice
        let rev1 = engine
            .get(&alice, &score_scope)
            .unwrap()
            .unwrap()
            .mod_revision;
        let updated = engine
            .compare_and_swap(&alice, score_scope.clone(), Some(rev1), json!(25))
            .unwrap();
        assert_eq!(updated.value, json!(25));
        assert!(updated.mod_revision > rev1);
        assert!(matches!(
            engine.compare_and_swap(&alice, score_scope.clone(), Some(rev1), json!(30)),
            Err(PekvError::CasConflict { .. })
        ));

        // 3. Reconnect replay from revision 1 then live pub/sub
        let mut sub = engine.watch(&bob, watch_pat, Some(1)).unwrap();
        let ev1 = sub.next().await.unwrap().unwrap();
        let ev2 = sub.next().await.unwrap().unwrap();
        assert_eq!(ev1.value, Some(json!(10)));
        assert_eq!(ev2.value, Some(json!(25)));

        // 4. Ephemeral lease auto-cleanup + Delete watch event
        let cancel = CancellationToken::new();
        let reaper = engine.spawn_lease_reaper(Duration::from_millis(15), cancel.clone());
        let lease = engine.grant_lease(&alice, Duration::from_millis(45));
        let eph_scope = NameScope::parse("ns:alice:mem:session:token").unwrap();
        let mut eph_sub = engine
            .watch(
                &sys,
                ScopePattern::parse("ns:alice:mem:session:*").unwrap(),
                None,
            )
            .unwrap();

        engine
            .put_with_lease(&alice, eph_scope.clone(), json!("active"), lease.lease_id)
            .unwrap();
        let put_ev = tokio::time::timeout(Duration::from_secs(1), eph_sub.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(put_ev.kind, WatchEventKind::Put);
        assert_eq!(put_ev.lease, Some(lease.lease_id));

        let del_ev = tokio::time::timeout(Duration::from_secs(1), eph_sub.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(del_ev.kind, WatchEventKind::Delete);
        assert_eq!(del_ev.scope, eph_scope);
        assert!(engine.get(&alice, &eph_scope).unwrap().is_none());

        cancel.cancel();
        let _ = reaper.await;
    }

    #[tokio::test]
    async fn test_engine_pub_sub_and_manual_lease_revoke() {
        let engine = PekvEngine::in_memory(SecurityMode::Open);
        let alice = CallerId::client("alice");
        let bob = CallerId::client("bob");

        let topic_scope = NameScope::parse("shared:alice:round").unwrap();
        let topic_pat = ScopePattern::parse("shared:alice:*").unwrap();
        let mut sub = engine.watch(&bob, topic_pat, None).unwrap();

        engine
            .publish(&alice, topic_scope.clone(), json!({"winner": "bob"}))
            .unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(1), sub.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(ev.kind, WatchEventKind::Publish);
        assert_eq!(ev.scope, topic_scope);
        assert_eq!(ev.value, Some(json!({"winner": "bob"})));

        // Manual revoke immediately removes ephemeral key
        let lease = engine.grant_lease(&alice, Duration::from_secs(60));
        let k = NameScope::parse("ns:alice:mem:cmd:play").unwrap();
        engine
            .put_with_lease(&alice, k.clone(), json!(1), lease.lease_id)
            .unwrap();
        assert!(engine.get(&alice, &k).unwrap().is_some());
        let revoked = engine.revoke_lease(&alice, lease.lease_id).unwrap();
        assert_eq!(revoked, vec![k.clone()]);
        assert!(engine.get(&alice, &k).unwrap().is_none());
    }

    #[test]
    fn test_engine_put_batch_is_atomic_and_respects_acl() {
        let engine = PekvEngine::in_memory(SecurityMode::Strict);
        let alice = CallerId::client("alice");
        let k1 = NameScope::parse("ns:alice:db:batch:k1").unwrap();
        let k2 = NameScope::parse("ns:bob:db:batch:k2").unwrap();

        // Batch containing an unauthorized scope fails before writing k1
        let err = engine
            .put_batch(&alice, vec![(k1.clone(), json!(1)), (k2, json!(2))])
            .unwrap_err();
        assert!(matches!(err, PekvError::AccessDenied { .. }));
        assert!(engine.get(&alice, &k1).unwrap().is_none());
        assert_eq!(engine.current_revision(), 0);

        // Authorized batch writes atomically in monotonic revision order
        let k3 = NameScope::parse("ns:alice:mem:batch:k3").unwrap();
        let mut sub = engine
            .watch(&alice, ScopePattern::parse("ns:alice:**").unwrap(), None)
            .unwrap();
        let recs = engine
            .put_batch(&alice, vec![(k1.clone(), json!(1)), (k3.clone(), json!(3))])
            .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].mod_revision, 1);
        assert_eq!(recs[1].mod_revision, 2);
        assert!(recs[0].persistent);
        assert!(!recs[1].persistent);
        assert_eq!(sub.try_next().unwrap().unwrap().revision, 1);
        assert_eq!(sub.try_next().unwrap().unwrap().revision, 2);
    }

    #[tokio::test]
    async fn test_list_watch_scan_pagination_typed_and_async_wrappers() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Profile {
            name: String,
            level: u32,
        }

        let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
        let alice = CallerId::client("alice");
        let bob = CallerId::client("bob");

        let ns_pat = ScopePattern::parse("ns:alice:mem:items:*").unwrap();

        // Empty scan_with_revision establishes clean starting watermark for List-Watch
        let (empty, start_rev) = engine.scan_with_revision(&alice, &ns_pat).unwrap();
        assert!(empty.is_empty());
        assert_eq!(start_rev, 0);

        // Watch from start_rev + 1 receives subsequent mutations seamlessly
        let mut sub = engine
            .watch(&alice, ns_pat.clone(), Some(start_rev + 1))
            .unwrap();

        // Populate via async conditional batch + typed put
        let k_a = NameScope::parse("ns:alice:mem:items:a").unwrap();
        let k_b = NameScope::parse("ns:alice:mem:items:b").unwrap();
        let k_c = NameScope::parse("ns:alice:mem:items:c").unwrap();
        let batch_recs = engine
            .compare_and_swap_batch_async(
                &alice,
                vec![
                    BatchWriteOp::cas(k_a.clone(), Some(0), json!(1)),
                    BatchWriteOp::cas(k_b.clone(), Some(0), json!(2)),
                ],
            )
            .await
            .unwrap();
        assert_eq!(batch_recs.len(), 2);

        engine
            .put_typed(
                &alice,
                k_c.clone(),
                &Profile {
                    name: "hero".to_string(),
                    level: 7,
                },
            )
            .unwrap();
        let got_profile: Profile = engine.get_as(&alice, &k_c).unwrap().unwrap();
        assert_eq!(got_profile.level, 7);

        // Low-overhead count, scan_keys, and cursor pagination
        assert_eq!(engine.count(&alice, &ns_pat).unwrap(), 3);
        assert_eq!(
            engine.scan_keys(&alice, &ns_pat).unwrap(),
            vec![k_a.clone(), k_b.clone(), k_c.clone()]
        );
        let page1 = engine.scan_page(&alice, &ns_pat, None, 2).unwrap();
        assert_eq!(page1.records.len(), 2);
        assert!(page1.has_more);
        let page2 = engine
            .scan_page(&alice, &ns_pat, page1.next_cursor.as_ref(), 2)
            .unwrap();
        assert_eq!(page2.records.len(), 1);
        assert!(!page2.has_more);
        assert_eq!(page2.records[0].scope, k_c);

        // Watch stream saw all 3 creations
        assert_eq!(sub.next().await.unwrap().unwrap().scope, k_a);
        assert_eq!(sub.next().await.unwrap().unwrap().scope, k_b);
        assert_eq!(sub.next().await.unwrap().unwrap().scope, k_c);

        // Lease rejection on `:db:` scopes and sticky-persistent keys
        let lease = engine.grant_lease(&alice, Duration::from_secs(30));
        let db_scope = NameScope::parse("ns:alice:db:cfg:k").unwrap();
        assert!(matches!(
            engine.put_with_lease(&alice, db_scope, json!(1), lease.lease_id),
            Err(PekvError::LeaseConflict { .. })
        ));
        let shared_cfg = NameScope::parse("shared:alice:sticky").unwrap();
        engine
            .put_persistent_async(&alice, shared_cfg.clone(), json!("v1"))
            .await
            .unwrap();
        assert!(matches!(
            engine.put_with_lease(&alice, shared_cfg.clone(), json!("v2"), lease.lease_id),
            Err(PekvError::LeaseConflict { .. })
        ));

        // Scoped mode isolates `ns:alice:**` from bob while allowing `shared:*` Read
        assert!(engine.get(&bob, &k_a).is_err());
        assert_eq!(
            engine.get(&bob, &shared_cfg).unwrap().unwrap().value,
            json!("v1")
        );

        // Async delete_matching
        let deleted = engine.delete_matching_async(&alice, &ns_pat).await.unwrap();
        assert_eq!(deleted.len(), 3);
        assert_eq!(engine.count(&alice, &ns_pat).unwrap(), 0);
    }

    #[cfg(feature = "redb")]
    #[test]
    fn test_sticky_persistence_and_acl_snapshot_across_redb_reopen() {
        let dir = std::env::temp_dir().join(format!("pekv_lib_reopen_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("state.redb");

        let alice = CallerId::client("alice");
        let bob = CallerId::client("bob");
        let shared_cfg = NameScope::parse("shared:alice:cfg").unwrap();
        let private_score = NameScope::parse("ns:alice:db:scores:u1").unwrap();

        {
            let engine = PekvEngine::open_redb(&db_path, SecurityMode::Strict).unwrap();
            let rec1 = engine
                .put_persistent(&alice, shared_cfg.clone(), json!("one"))
                .unwrap();
            assert!(rec1.persistent);
            // CAS preserves persistent=true even on `shared:` scope
            let rec2 = engine
                .compare_and_swap(
                    &alice,
                    shared_cfg.clone(),
                    Some(rec1.mod_revision),
                    json!("two"),
                )
                .unwrap();
            assert!(rec2.persistent);

            engine
                .put(&alice, private_score.clone(), json!(99))
                .unwrap();
            engine.acl().upsert_rule(AclRule::allow(
                Some(bob.clone()),
                private_score.to_exact_pattern(),
                vec![ScopeAction::Read],
            ));
            engine.save_acl_snapshot().unwrap();
        }

        {
            let reopened = PekvEngine::open_redb(&db_path, SecurityMode::Strict).unwrap();
            // Dynamic ACL rule not yet loaded -> bob denied
            assert!(reopened.get(&bob, &private_score).is_err());
            // Restore ACL snapshot -> bob allowed, sticky persistent `shared:alice:cfg` restored
            assert!(reopened.load_acl_snapshot().unwrap().is_some());
            assert_eq!(
                reopened.get(&bob, &private_score).unwrap().unwrap().value,
                json!(99)
            );
            assert_eq!(
                reopened.get(&alice, &shared_cfg).unwrap().unwrap().value,
                json!("two")
            );
            // Delete removes sticky persistent entry from redb permanently
            assert!(reopened.delete(&alice, &shared_cfg).unwrap().is_some());
        }

        let reopened2 = PekvEngine::open_redb(&db_path, SecurityMode::Strict).unwrap();
        assert!(reopened2.get(&alice, &shared_cfg).unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
