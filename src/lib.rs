//! Protocol-agnostic hierarchical KV storage, ACL permission engine, lease lifecycle,
//! and revision-based watch bus.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

/// Hierarchical caller, action, and rule-based ACL evaluation.
pub mod acl;
/// Structured error types returned across `pekv`.
pub mod error;
/// Ephemeral lease lifecycle management and TTL expiration tracking.
pub mod lease;
/// Colon-delimited scope paths, wildcard patterns, and trie matching.
pub mod scope;
/// Dual-layer storage engine (`DashMap` hot cache + pluggable persistent backends).
pub mod storage;
/// Revision-indexed ring-buffer replay and reactive broadcast hub.
pub mod watch;

pub use acl::{AclEngine, AclRule, CallerId, RuleEffect, ScopeAction, SecurityMode};
pub use error::PekvError;
pub use lease::{LeaseGrant, LeaseId, LeaseManager};
pub use scope::{
    NameScope, PatternSegment, ScopePattern, ScopeTrie, decode_segment, encode_segment,
};
#[cfg(feature = "redb")]
pub use storage::{DEFAULT_REDB_KV_TABLE, RedbKvBackend};
pub use storage::{
    DashMap, KvBackend, KvRecord, MemoryKvBackend, StorageEngine, is_persistent_scope,
};
pub use watch::{
    DEFAULT_WATCH_HISTORY_CAPACITY, WatchEvent, WatchEventKind, WatchHub, WatchSubscription,
};

use chrono::Utc;
#[cfg(feature = "redb")]
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Unified protocol-agnostic state kernel combining hierarchical [`NameScope`] addressing,
/// [`AclEngine`] permission enforcement, [`StorageEngine`] dual-layer storage + CAS,
/// [`LeaseManager`] ephemeral lifecycles, and [`WatchHub`] revision-indexed subscriptions.
#[derive(Debug)]
pub struct PekvEngine {
    acl: Arc<AclEngine>,
    storage: Arc<StorageEngine>,
    leases: Arc<LeaseManager>,
    watch: Arc<WatchHub>,
}

impl PekvEngine {
    /// Construct an engine using the provided [`KvBackend`] and [`SecurityMode`].
    pub fn new(
        backend: Arc<dyn KvBackend>,
        security_mode: SecurityMode,
    ) -> Result<Self, PekvError> {
        let storage = Arc::new(StorageEngine::new(backend)?);
        Ok(Self {
            acl: Arc::new(AclEngine::new(security_mode)),
            storage,
            leases: Arc::new(LeaseManager::new()),
            watch: Arc::new(WatchHub::default()),
        })
    }

    /// Construct a pure in-memory engine backed by [`MemoryKvBackend`].
    #[must_use]
    pub fn in_memory(security_mode: SecurityMode) -> Self {
        let backend = Arc::new(MemoryKvBackend::new());
        Self::new(backend, security_mode).expect("MemoryKvBackend initialization cannot fail")
    }

    /// Open a persistent `redb` database at `db_path` and wrap it in [`PekvEngine`].
    #[cfg(feature = "redb")]
    pub fn open_redb(
        db_path: impl AsRef<Path>,
        security_mode: SecurityMode,
    ) -> Result<Self, PekvError> {
        let backend = Arc::new(RedbKvBackend::open(db_path)?);
        Self::new(backend, security_mode)
    }

    /// Wrap an existing shared `redb::Database` inside [`PekvEngine`].
    #[cfg(feature = "redb")]
    pub fn from_redb(
        db: Arc<redb::Database>,
        security_mode: SecurityMode,
    ) -> Result<Self, PekvError> {
        let backend = Arc::new(RedbKvBackend::from_database(db)?);
        Self::new(backend, security_mode)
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

    /// Write a persistent or in-memory value (persistence determined by [`is_persistent_scope`]).
    pub fn put(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        let persistent = is_persistent_scope(&scope);
        self.put_inner(caller, scope, value, None, None, persistent)
    }

    /// Write a persistent value to both hot cache and [`KvBackend`] regardless of scope prefix.
    pub fn put_persistent(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(caller, scope, value, None, None, true)
    }

    /// Write an ephemeral value kept in the hot cache only (not written to [`KvBackend`]).
    pub fn put_volatile(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(caller, scope, value, None, None, false)
    }

    /// Atomically validate ACLs for all entries and commit them as a single batch.
    pub fn put_batch(
        &self,
        caller: &CallerId,
        entries: Vec<(NameScope, serde_json::Value)>,
    ) -> Result<Vec<KvRecord>, PekvError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        for (scope, _) in &entries {
            self.acl.check_access(caller, scope, ScopeAction::Write)?;
        }
        self.reap_expired_leases();

        let now_ms = Utc::now().timestamp_millis();
        let items: Vec<(NameScope, serde_json::Value, bool)> = entries
            .into_iter()
            .map(|(scope, value)| {
                let persistent = is_persistent_scope(&scope);
                (scope, value, persistent)
            })
            .collect();

        let results = self
            .storage
            .mutate_locked(|ctx| ctx.put_batch_records(items, now_ms))?;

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
    }

    /// Write an ephemeral value attached to `lease_id`.
    pub fn put_with_lease(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
        lease_id: LeaseId,
    ) -> Result<KvRecord, PekvError> {
        self.put_inner(caller, scope, value, None, Some(lease_id), false)
    }

    /// Atomically compare `mod_revision` (use `Some(0)` to assert key absence) and update `scope`.
    pub fn compare_and_swap(
        &self,
        caller: &CallerId,
        scope: NameScope,
        expected_mod_revision: Option<u64>,
        new_value: serde_json::Value,
    ) -> Result<KvRecord, PekvError> {
        let persistent = is_persistent_scope(&scope);
        self.put_inner(
            caller,
            scope,
            new_value,
            expected_mod_revision,
            None,
            persistent,
        )
    }

    fn put_inner(
        &self,
        caller: &CallerId,
        scope: NameScope,
        value: serde_json::Value,
        expected_mod_revision: Option<u64>,
        lease: Option<LeaseId>,
        persistent: bool,
    ) -> Result<KvRecord, PekvError> {
        self.acl.check_access(caller, &scope, ScopeAction::Write)?;
        self.reap_expired_leases();

        if let Some(lid) = lease {
            self.leases.attach_key(lid, scope.clone())?;
        }

        let now_ms = Utc::now().timestamp_millis();
        let res = self.storage.mutate_locked(|ctx| {
            let (next, prev) = ctx.put_record(
                scope.clone(),
                value,
                expected_mod_revision,
                lease,
                persistent,
                now_ms,
            )?;
            if let Some(prev_rec) = &prev
                && let Some(prev_lease) = prev_rec.lease
                && Some(prev_lease) != lease
            {
                self.leases.detach_key(prev_lease, &scope);
            }
            Ok((next, prev))
        });

        match res {
            Ok((next, prev)) => {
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
    }

    /// Delete a single key after checking [`ScopeAction::Write`].
    pub fn delete(
        &self,
        caller: &CallerId,
        scope: &NameScope,
    ) -> Result<Option<KvRecord>, PekvError> {
        self.acl.check_access(caller, scope, ScopeAction::Write)?;
        let removed = self.storage.mutate_locked(|ctx| ctx.delete_record(scope))?;
        if let Some((prev, rev)) = removed {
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
                timestamp_ms: Utc::now().timestamp_millis(),
            });
            return Ok(Some(prev));
        }
        Ok(None)
    }

    /// Delete all keys matching `pattern` for which `caller` holds [`ScopeAction::Write`].
    pub fn delete_prefix(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
    ) -> Result<Vec<KvRecord>, PekvError> {
        self.acl
            .check_pattern_access(caller, pattern, ScopeAction::Write)?;
        let removed = self.storage.mutate_locked(|ctx| {
            let candidates = ctx.scan(pattern);
            let authorized_scopes: Vec<NameScope> = candidates
                .into_iter()
                .filter(|r| {
                    self.acl
                        .check_access(caller, &r.scope, ScopeAction::Write)
                        .is_ok()
                })
                .map(|r| r.scope)
                .collect();
            ctx.delete_matching(&authorized_scopes)
        })?;

        let now_ms = Utc::now().timestamp_millis();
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
    }

    /// Publish an ephemeral pub/sub payload to `scope` (requiring [`ScopeAction::Write`]),
    /// advancing the global `Revision` and notifying matching [`WatchHub`] subscribers.
    pub fn publish(
        &self,
        caller: &CallerId,
        scope: NameScope,
        payload: serde_json::Value,
    ) -> Result<u64, PekvError> {
        self.acl.check_access(caller, &scope, ScopeAction::Write)?;
        let rev = self.storage.allocate_revision();
        self.watch.emit(WatchEvent {
            revision: rev,
            kind: WatchEventKind::Publish,
            scope,
            value: Some(payload),
            prev_value: None,
            mod_revision: rev,
            lease: None,
            caller: caller.clone(),
            timestamp_ms: Utc::now().timestamp_millis(),
        });
        Ok(rev)
    }

    /// Grant a new lease with duration `ttl`.
    pub fn grant_lease(&self, ttl: Duration) -> LeaseGrant {
        self.leases.grant_lease(ttl)
    }

    /// Extend an active lease's TTL.
    pub fn keep_alive_lease(&self, lease_id: LeaseId) -> Result<LeaseGrant, PekvError> {
        self.leases.keep_alive(lease_id)
    }

    /// Revoke `lease_id` and immediately delete all bound ephemeral keys, emitting `Delete` events.
    pub fn revoke_lease(
        &self,
        caller: &CallerId,
        lease_id: LeaseId,
    ) -> Result<Vec<NameScope>, PekvError> {
        let scopes = self.leases.revoke_lease(lease_id)?;
        let removed = self
            .storage
            .mutate_locked(|ctx| ctx.delete_matching(&scopes))?;
        let now_ms = Utc::now().timestamp_millis();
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
    }

    /// Reap all expired leases, cascade-deleting their ephemeral keys and emitting `Delete` events.
    pub fn reap_expired_leases(&self) -> Vec<NameScope> {
        let expired = self.leases.collect_expired(Instant::now());
        if expired.is_empty() {
            return Vec::new();
        }
        let now_ms = Utc::now().timestamp_millis();
        let mut all_deleted = Vec::new();
        for (lease_id, scopes) in expired {
            if scopes.is_empty() {
                continue;
            }
            if let Ok(removed) = self
                .storage
                .mutate_locked(|ctx| ctx.delete_matching(&scopes))
            {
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
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let ev1 = sub.next().await.unwrap();
        let ev2 = sub.next().await.unwrap();
        assert_eq!(ev1.value, Some(json!(10)));
        assert_eq!(ev2.value, Some(json!(25)));

        // 4. Ephemeral lease auto-cleanup + Delete watch event
        let cancel = CancellationToken::new();
        let reaper = engine.spawn_lease_reaper(Duration::from_millis(15), cancel.clone());
        let lease = engine.grant_lease(Duration::from_millis(45));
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
            .unwrap();
        assert_eq!(put_ev.kind, WatchEventKind::Put);
        assert_eq!(put_ev.lease, Some(lease.lease_id));

        let del_ev = tokio::time::timeout(Duration::from_secs(1), eph_sub.next())
            .await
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
            .unwrap();
        assert_eq!(ev.kind, WatchEventKind::Publish);
        assert_eq!(ev.scope, topic_scope);
        assert_eq!(ev.value, Some(json!({"winner": "bob"})));

        // Manual revoke immediately removes ephemeral key
        let lease = engine.grant_lease(Duration::from_secs(60));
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
        assert_eq!(sub.try_next().unwrap().revision, 1);
        assert_eq!(sub.try_next().unwrap().revision, 2);
    }
}
