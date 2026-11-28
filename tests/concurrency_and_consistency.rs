use parking_lot::Mutex;
use pekv::{
    AclRule, BatchWriteOp, CallerId, EngineConfig, KvBackend, MemoryKvBackend, NameScope,
    PekvEngine, PekvError, PersistenceMode, ScopeAction, ScopePattern, SecurityMode,
    WatchEventKind,
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_publish_and_writes_preserve_strict_watch_order() {
    let engine = Arc::new(PekvEngine::in_memory_with_config(
        SecurityMode::Open,
        EngineConfig::new()
            .with_watch_history_capacity(4096)
            .with_watch_channel_capacity(2048),
    ));
    let sys = CallerId::system();
    let pat = ScopePattern::parse("**").unwrap();
    let mut sub = engine.watch(&sys, pat, None).unwrap();

    let tasks_count = 4usize;
    let iters_per_task = 40usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(tasks_count));

    let mut handles = Vec::new();
    for worker in 0..tasks_count {
        let eng = Arc::clone(&engine);
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let caller = CallerId::client(format!("worker_{}", worker));
            b.wait().await;
            for i in 0..iters_per_task {
                let k_main =
                    NameScope::parse(&format!("ns:worker_{}:mem:k:{}", worker, i)).unwrap();
                let k_b1 = NameScope::parse(&format!("ns:worker_{}:mem:b1:{}", worker, i)).unwrap();
                let k_b2 = NameScope::parse(&format!("ns:worker_{}:mem:b2:{}", worker, i)).unwrap();
                let topic = NameScope::parse(&format!("shared:worker_{}:evt", worker)).unwrap();

                eng.put(&caller, k_main.clone(), json!(i)).unwrap();
                eng.compare_and_swap_batch(
                    &caller,
                    vec![
                        BatchWriteOp::cas(k_b1, Some(0), json!(i)),
                        BatchWriteOp::cas(k_b2, Some(0), json!(i + 1)),
                    ],
                )
                .unwrap();
                eng.publish(&caller, topic, json!({"worker": worker, "i": i}))
                    .unwrap();
                let deleted = eng.delete(&caller, &k_main).unwrap();
                assert!(deleted.is_some());
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    // Each iteration performs: 1 put + 2 batch puts + 1 publish + 1 delete = 5 watch events.
    let expected_total = tasks_count * iters_per_task * 5;
    assert_eq!(engine.current_revision(), expected_total as u64);

    for expected_rev in 1..=(expected_total as u64) {
        let ev = tokio::time::timeout(Duration::from_secs(2), sub.next())
            .await
            .expect("watch timed out waiting for revision")
            .expect("watch closed unexpectedly")
            .expect("watch errored unexpectedly");
        assert_eq!(
            ev.revision, expected_rev,
            "watch stream must deliver strictly consecutive revisions without reordering or drops"
        );
    }
}

#[test]
fn expired_lease_keep_alive_and_attach_never_leak_orphan_keys() {
    let engine = PekvEngine::in_memory(SecurityMode::Strict);
    let alice = CallerId::client("alice");
    let lease = engine.grant_lease(&alice, Duration::from_millis(25));
    let k1 = NameScope::parse("ns:alice:mem:sess:k1").unwrap();
    let k2 = NameScope::parse("ns:alice:mem:sess:k2").unwrap();

    engine
        .put_with_lease(&alice, k1.clone(), json!("active"), lease.lease_id)
        .unwrap();

    // Sleep past TTL without running background reaper.
    std::thread::sleep(Duration::from_millis(45));

    // Direct LeaseManager check first via engine's handle, OR put_with_lease/keep_alive_lease
    // Notice both put_with_lease (which checks lease attachment inside reap -> wait):
    // Test raw LeaseManager first so keep_alive / attach_key are directly exercised before collect_expired!
    let mgr_grant = engine
        .leases()
        .grant_lease(alice.clone(), Duration::from_millis(20));
    let orphan_scope = NameScope::parse("ns:alice:mem:sess:orphan").unwrap();
    engine
        .leases()
        .attach_key(&alice, mgr_grant.lease_id, orphan_scope.clone())
        .unwrap();
    std::thread::sleep(Duration::from_millis(35));

    assert!(matches!(
        engine.leases().keep_alive(&alice, mgr_grant.lease_id),
        Err(PekvError::LeaseNotFound { .. })
    ));
    assert!(matches!(
        engine
            .leases()
            .attach_key(&alice, mgr_grant.lease_id, k2.clone()),
        Err(PekvError::LeaseNotFound { .. })
    ));
    // Expired entry must still be present in LeaseManager until reaped!
    let drained = engine.leases().collect_expired(std::time::Instant::now());
    assert_eq!(drained.len(), 2); // `lease` + `mgr_grant`

    // Re-run cleanly through `PekvEngine`: expired keep_alive_lease reaps `k_live` too
    let lease2 = engine.grant_lease(&alice, Duration::from_millis(20));
    let mut sub = engine
        .watch(
            &alice,
            ScopePattern::parse("ns:alice:mem:sess:*").unwrap(),
            None,
        )
        .unwrap();
    engine
        .put_with_lease(&alice, k2.clone(), json!("v"), lease2.lease_id)
        .unwrap();
    assert_eq!(sub.try_next().unwrap().unwrap().kind, WatchEventKind::Put);

    std::thread::sleep(Duration::from_millis(40));
    assert!(matches!(
        engine.keep_alive_lease(&alice, lease2.lease_id),
        Err(PekvError::LeaseNotFound { .. })
    ));
    // `keep_alive_lease` on an expired lease triggers reaping, deleting `k2` cleanly!
    let del_ev = sub.try_next().unwrap().unwrap();
    assert_eq!(del_ev.kind, WatchEventKind::Delete);
    assert_eq!(del_ev.scope, k2);
    assert!(engine.get(&alice, &k2).unwrap().is_none());
}

#[test]
fn lease_ownership_and_revoke_acl_enforcement() {
    let engine = PekvEngine::in_memory(SecurityMode::Strict);
    let alice = CallerId::client("alice");
    let bob = CallerId::client("bob");
    let sys = CallerId::system();

    let alice_lease = engine.grant_lease(&alice, Duration::from_secs(60));
    let empty_lease = engine.grant_lease(&alice, Duration::from_secs(60));
    let k1 = NameScope::parse("ns:alice:mem:lease:k1").unwrap();
    engine
        .put_with_lease(&alice, k1.clone(), json!(1), alice_lease.lease_id)
        .unwrap();

    // Cross-client keep_alive, attach, and revoke (both non-empty and empty leases) fail with AccessDenied.
    assert!(matches!(
        engine.keep_alive_lease(&bob, alice_lease.lease_id),
        Err(PekvError::AccessDenied { .. })
    ));
    assert!(matches!(
        engine.put_with_lease(
            &bob,
            NameScope::parse("ns:bob:mem:hijack").unwrap(),
            json!(2),
            alice_lease.lease_id
        ),
        Err(PekvError::AccessDenied { .. })
    ));
    assert!(matches!(
        engine.revoke_lease(&bob, alice_lease.lease_id),
        Err(PekvError::AccessDenied { .. })
    ));
    assert!(matches!(
        engine.revoke_lease(&bob, empty_lease.lease_id),
        Err(PekvError::AccessDenied { .. })
    ));

    // Even owner cannot revoke if an explicit Deny rule blocks Write on the bound key.
    engine.acl().upsert_rule(AclRule::deny(
        Some(alice.clone()),
        k1.to_exact_pattern(),
        vec![ScopeAction::Write],
    ));
    assert!(matches!(
        engine.revoke_lease(&alice, alice_lease.lease_id),
        Err(PekvError::AccessDenied { .. })
    ));
    assert!(engine.get(&alice, &k1).unwrap().is_some());

    // System caller can always revoke and clean up.
    let revoked = engine.revoke_lease(&sys, alice_lease.lease_id).unwrap();
    assert_eq!(revoked, vec![k1.clone()]);
    assert!(engine.get(&alice, &k1).unwrap().is_none());

    // Owner succeeds on their empty lease.
    assert!(
        engine
            .revoke_lease(&alice, empty_lease.lease_id)
            .unwrap()
            .is_empty()
    );
}

struct TrackingBackend {
    inner: MemoryKvBackend,
    apply_calls: AtomicUsize,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    fail_next_apply: Mutex<bool>,
}

impl TrackingBackend {
    fn new() -> Self {
        Self {
            inner: MemoryKvBackend::new(),
            apply_calls: AtomicUsize::new(0),
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            fail_next_apply: Mutex::new(false),
        }
    }
}

impl KvBackend for TrackingBackend {
    fn load_all(&self) -> Result<Vec<(String, Vec<u8>)>, PekvError> {
        self.inner.load_all()
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, PekvError> {
        self.inner.get(key)
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), PekvError> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put(key, value)
    }

    fn put_batch(&self, entries: &[(String, Vec<u8>)]) -> Result<(), PekvError> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_batch(entries)
    }

    fn delete(&self, key: &str) -> Result<bool, PekvError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(key)
    }

    fn delete_batch(&self, keys: &[String]) -> Result<usize, PekvError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_batch(keys)
    }

    fn apply_batch(&self, puts: &[(String, Vec<u8>)], deletes: &[String]) -> Result<(), PekvError> {
        self.apply_calls.fetch_add(1, Ordering::SeqCst);
        let mut fail = self.fail_next_apply.lock();
        if *fail {
            *fail = false;
            return Err(PekvError::Backend(
                "injected apply_batch failure".to_string(),
            ));
        }
        self.inner.apply_batch(puts, deletes)
    }

    fn is_blocking(&self) -> bool {
        false
    }
}

#[test]
fn mixed_persistent_and_volatile_batch_uses_single_apply_batch() {
    let backend = Arc::new(TrackingBackend::new());
    let engine = PekvEngine::new(backend.clone(), SecurityMode::Strict).unwrap();
    let alice = CallerId::client("alice");

    let k_to_volatile = NameScope::parse("shared:alice:to_volatile").unwrap();
    let k_to_persist = NameScope::parse("shared:alice:to_persist").unwrap();

    engine
        .put_persistent(&alice, k_to_volatile.clone(), json!("persisted_initially"))
        .unwrap();

    // First inject a failure into apply_batch and ensure hot cache / revision remain untouched.
    *backend.fail_next_apply.lock() = true;
    let err = engine
        .compare_and_swap_batch(
            &alice,
            vec![
                BatchWriteOp::put(k_to_volatile.clone(), json!("now_volatile"))
                    .with_persistence(PersistenceMode::Volatile),
                BatchWriteOp::put(k_to_persist.clone(), json!("now_persistent"))
                    .with_persistence(PersistenceMode::Persistent),
            ],
        )
        .unwrap_err();
    assert!(matches!(err, PekvError::Backend(_)));
    assert_eq!(
        engine.get(&alice, &k_to_volatile).unwrap().unwrap().value,
        json!("persisted_initially")
    );
    assert!(engine.get(&alice, &k_to_persist).unwrap().is_none());
    assert_eq!(engine.current_revision(), 1);

    // Reset counters and execute mixed batch cleanly via single apply_batch call.
    backend.apply_calls.store(0, Ordering::SeqCst);
    backend.put_calls.store(0, Ordering::SeqCst);
    backend.delete_calls.store(0, Ordering::SeqCst);

    let recs = engine
        .compare_and_swap_batch(
            &alice,
            vec![
                BatchWriteOp::put(k_to_volatile.clone(), json!("now_volatile"))
                    .with_persistence(PersistenceMode::Volatile),
                BatchWriteOp::put(k_to_persist.clone(), json!("now_persistent"))
                    .with_persistence(PersistenceMode::Persistent),
            ],
        )
        .unwrap();
    assert_eq!(recs.len(), 2);
    assert!(!recs[0].persistent);
    assert!(recs[1].persistent);
    assert_eq!(backend.apply_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.put_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.delete_calls.load(Ordering::SeqCst), 0);

    // Reloading from backend confirms k_to_volatile was removed and k_to_persist remained.
    let reloaded = PekvEngine::new(backend, SecurityMode::Strict).unwrap();
    assert!(reloaded.get(&alice, &k_to_volatile).unwrap().is_none());
    assert_eq!(
        reloaded.get(&alice, &k_to_persist).unwrap().unwrap().value,
        json!("now_persistent")
    );

    #[cfg(feature = "redb")]
    {
        let dir =
            std::env::temp_dir().join(format!("pekv_mixed_batch_redb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("mixed.redb");
        {
            let redb_eng = PekvEngine::open_redb(&db_path, SecurityMode::Strict).unwrap();
            redb_eng
                .put_persistent(&alice, k_to_volatile.clone(), json!("v1"))
                .unwrap();
            redb_eng
                .compare_and_swap_batch(
                    &alice,
                    vec![
                        BatchWriteOp::put(k_to_volatile.clone(), json!("v2"))
                            .with_persistence(PersistenceMode::Volatile),
                        BatchWriteOp::put(k_to_persist.clone(), json!("p1"))
                            .with_persistence(PersistenceMode::Persistent),
                    ],
                )
                .unwrap();
        }
        let reopened = PekvEngine::open_redb(&db_path, SecurityMode::Strict).unwrap();
        assert!(reopened.get(&alice, &k_to_volatile).unwrap().is_none());
        assert_eq!(
            reopened.get(&alice, &k_to_persist).unwrap().unwrap().value,
            json!("p1")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_watch_linearizability_under_concurrent_writes() {
    let engine = Arc::new(PekvEngine::in_memory_with_config(
        SecurityMode::Scoped,
        EngineConfig::new()
            .with_watch_history_capacity(4096)
            .with_watch_channel_capacity(2048),
    ));
    let alice = CallerId::client("alice");
    let watch_pat = ScopePattern::parse("ns:alice:mem:lw:*").unwrap();

    // Seed initial state while writers are already starting up.
    for i in 0..10 {
        engine
            .put(
                &alice,
                NameScope::parse(&format!("ns:alice:mem:lw:seed_{}", i)).unwrap(),
                json!(i),
            )
            .unwrap();
    }

    let mut writers = Vec::new();
    for w in 0..3 {
        let eng = Arc::clone(&engine);
        let caller = alice.clone();
        writers.push(tokio::spawn(async move {
            for j in 0..30 {
                let s = NameScope::parse(&format!("ns:alice:mem:lw:w{}_{}", w, j)).unwrap();
                eng.put(&caller, s.clone(), json!(j)).unwrap();
                if j % 5 == 0 {
                    eng.delete(&caller, &s).unwrap();
                }
            }
        }));
    }

    let (snapshot, snap_rev) = engine.scan_with_revision(&alice, &watch_pat).unwrap();
    let mut sub = engine
        .watch(&alice, watch_pat.clone(), Some(snap_rev + 1))
        .unwrap();

    for h in writers {
        h.await.unwrap();
    }
    let target_rev = engine.current_revision();

    let mut view: HashMap<NameScope, serde_json::Value> =
        snapshot.into_iter().map(|r| (r.scope, r.value)).collect();

    while let Some(ev) = sub.try_next() {
        let ev = ev.unwrap();
        assert!(ev.revision > snap_rev);
        match ev.kind {
            WatchEventKind::Put => {
                view.insert(ev.scope, ev.value.unwrap());
            }
            WatchEventKind::Delete => {
                view.remove(&ev.scope);
            }
            WatchEventKind::Publish => {}
            _ => {}
        }
        if ev.revision >= target_rev {
            break;
        }
    }

    let expected: BTreeMap<NameScope, serde_json::Value> = engine
        .scan(&alice, &watch_pat)
        .unwrap()
        .into_iter()
        .map(|r| (r.scope, r.value))
        .collect();
    let actual: BTreeMap<NameScope, serde_json::Value> = view.into_iter().collect();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn small_watch_channel_capacity_honored_with_gapless_lag_recovery() {
    let engine = PekvEngine::in_memory_with_config(
        SecurityMode::Open,
        EngineConfig::new()
            .with_watch_history_capacity(64)
            .with_watch_channel_capacity(2),
    );
    let alice = CallerId::client("alice");
    let pat = ScopePattern::parse("ns:alice:mem:tiny:*").unwrap();
    let mut sub = engine.watch(&alice, pat, None).unwrap();

    for i in 1..=10u64 {
        let k = NameScope::parse(&format!("ns:alice:mem:tiny:k{}", i)).unwrap();
        engine.put(&alice, k, json!(i)).unwrap();
    }

    for expected in 1..=10u64 {
        let ev = sub.next().await.unwrap().unwrap();
        assert_eq!(ev.revision, expected);
    }
}
