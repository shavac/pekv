use pekv::{
    AclRule, BatchWriteOp, CallerId, EngineConfig, NameScope, PekvEngine, PekvError, ScopeAction,
    ScopePattern, SecurityMode, WatchEventKind,
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), PekvError> {
    let config = EngineConfig::new()
        .with_max_value_bytes(Some(64 * 1024))
        .with_max_keys(Some(10_000))
        .with_owner_prefixes(["tenant", "shared"])
        .with_public_read_prefixes(["shared"]);
    let engine = Arc::new(PekvEngine::in_memory_with_config(
        SecurityMode::Scoped,
        config,
    ));
    let alice = CallerId::client("alice");
    let bob = CallerId::client("bob");

    // Race-free List-Watch setup (safe even when initial scan is empty).
    let db_root = NameScope::parse("tenant:alice:db")?;
    let watch_pat = db_root.to_subtree_pattern();
    let (initial, base_rev) = engine.scan_with_revision(&alice, &watch_pat)?;
    assert!(initial.is_empty());

    // Grant bob Read + Watch on alice's db subtree; `tenant:alice:mem:**` stays isolated.
    engine.acl().upsert_rule(AclRule::allow(
        Some(bob.clone()),
        watch_pat.clone(),
        vec![ScopeAction::Read, ScopeAction::Watch],
    ));
    let mut sub = engine.watch(&bob, watch_pat.clone(), Some(base_rev + 1))?;

    // Optimistic CAS create + conditional multi-key batch transaction (async wrapper).
    let u1 = db_root.child("scores")?.child_encoded("user:1")?;
    let total = db_root.child("stats")?.child("total")?;
    let r1 = engine
        .compare_and_swap_async(&alice, u1.clone(), Some(0), json!(10))
        .await?;
    engine
        .compare_and_swap_batch_async(
            &alice,
            vec![
                BatchWriteOp::cas(u1.clone(), Some(r1.mod_revision), json!(25)),
                BatchWriteOp::cas(total.clone(), Some(0), json!(25)),
            ],
        )
        .await?;

    // Consume ordered live watch events.
    assert_eq!(sub.next().await.unwrap()?.value, Some(json!(10)));
    assert_eq!(sub.next().await.unwrap()?.value, Some(json!(25)));
    assert_eq!(sub.next().await.unwrap()?.scope, total);

    // Public shared scope readable by bob automatically in `SecurityMode::Scoped`.
    let announcement = NameScope::parse("shared:alice:motd")?;
    engine.put_persistent(&alice, announcement.clone(), json!("hello"))?;
    assert_eq!(
        engine.get(&bob, &announcement)?.unwrap().value,
        json!("hello")
    );

    // Ephemeral leased key with background reaper.
    let cancel = CancellationToken::new();
    let reaper = engine.spawn_lease_reaper(Duration::from_millis(15), cancel.clone());
    let lease = engine.grant_lease(&alice, Duration::from_millis(60));
    let eph = NameScope::parse("tenant:alice:mem:session:token")?;
    let mut eph_sub = engine.watch(
        &alice,
        ScopePattern::parse("tenant:alice:mem:session:*")?,
        None,
    )?;

    engine.put_with_lease(&alice, eph.clone(), json!("active"), lease.lease_id)?;
    assert_eq!(eph_sub.next().await.unwrap()?.kind, WatchEventKind::Put);
    assert_eq!(eph_sub.next().await.unwrap()?.kind, WatchEventKind::Delete);
    assert!(engine.get(&alice, &eph)?.is_none());

    // Ephemeral Pub/Sub broadcast.
    let topic = NameScope::parse("shared:alice:events")?;
    let rev = engine.publish(&alice, topic, json!({"ok": true}))?;
    println!("Quickstart completed cleanly at revision {}", rev);

    cancel.cancel();
    let _ = reaper.await;
    Ok(())
}
