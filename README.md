# pekv

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/shavac/pekv/blob/main/LICENSE-MIT)

`pekv` is a protocol-agnostic, embedded hierarchical KV state kernel inspired by single-node etcd and Consul semantics, written in pure Rust (Edition 2024, MSRV 1.88).

It combines five orthogonal primitives in one lightweight crate:
- **Hierarchical Scopes & Trie Matching (`scope`)**: Strictly validated `:`-delimited paths, traversal-safe ergonomic segment builders, and wildcard pattern matching (`*` and `**`).
- **Dynamic Allow/Deny Access Control (`acl`)**: Unified entry authorization by caller (`System` / `Client`), action (`Read` / `Write` / `Watch` / `Admin`), rule specificity, configurable owner/public-read prefixes, `explain()` diagnostics, and serializable ACL snapshots.
- **Dual-Layer Storage & Optimistic Transactions (`storage`)**: Sharded in-memory hot cache + pluggable persistent backend (`KvBackend`, with built-in in-memory and optional `redb` ACID backends) + global monotonic `Revision`, sticky persistence, capacity limits, single-key & multi-key CAS (`compare_and_swap_batch`), atomic mixed-batch commits (`apply_batch`), low-overhead scans, and `spawn_blocking`-aware async write helpers.
- **Leases & Ephemeral Lifecycles (`lease`)**: Owner-scoped TTL grant, keep-alive renewal, ACL-enforced revocation, conflict prevention against persistent scopes/keys, and automatic background reaping.
- **Revision-Indexed Reactive Watch (`watch`)**: Bounded ring-buffer history + `ScopeTrie`-indexed per-subscriber channels with ordered delivery, gapless slow-consumer lag recovery, and linearizable `scan_with_revision` List-Watch closure.

### Architecture & Safety Guarantees
- **Zero Web or Framework Coupling**: No dependency on `axum`, `http`, `hyper`, `tauri`, `chrono`, or domain-specific protocols; hosts map their own domain concepts onto `NameScope` and custom `KvBackend` implementations.
- **Memory Safety & Forward Compatibility**: Built with `#![forbid(unsafe_code)]`, `#![warn(missing_docs, missing_debug_implementations)]`, and `#[non_exhaustive]` on extensible public enums/structs.

---

## Installation & Cargo Features

- Crate name: `pekv`
- Version: `0.1.0`
- Rust Edition: `2024` (MSRV `1.88`)
- License: `MIT OR Apache-2.0`

### Standard Dependency

```toml
[dependencies]
pekv = "0.1"
```

When developing against a local checkout alongside another workspace, override via `[patch.crates-io]`:

```toml
[patch.crates-io]
pekv = { path = "/path/to/pekv" }
```

### Feature Flags

| Feature | Enabled by Default | Description |
| --- | :---: | --- |
| `redb` | Yes | Enables embedded ACID persistence via `RedbKvBackend`, `PekvEngine::open_redb`, and `PekvEngine::from_redb` |

For pure in-memory usage or custom `KvBackend` integrations without `redb`:

```toml
[dependencies]
pekv = { version = "0.1", default-features = false }
```

---

## Public Exports Overview

### Root Re-Exports (`pekv::*`)

| Category | Exported Items |
| --- | --- |
| **Unified Engine & Config** | `PekvEngine`, `EngineConfig` |
| **Error Type** | `PekvError` |
| **Hierarchical Scopes** | `NameScope`, `PatternSegment`, `ScopePattern`, `ScopeTrie`, `encode_segment`, `decode_segment` |
| **Access Control** | `AclDecision`, `AclDecisionReason`, `AclEngine`, `AclRule`, `AclSnapshot`, `CallerId`, `RuleEffect`, `ScopeAction`, `SecurityMode` |
| **Storage Engine** | `BatchWriteOp`, `KvBackend`, `KvRecord`, `MemoryKvBackend`, `PersistenceMode`, `ScanPage`, `StorageEngine`, `StorageLimits`, `is_persistent_scope`, `redb` (`feature = "redb"`), `RedbKvBackend` (`feature = "redb"`), `DEFAULT_REDB_KV_TABLE` (`feature = "redb"`) |
| **Lease Lifecycle** | `LeaseId`, `LeaseGrant`, `LeaseManager` |
| **Watch Bus** | `DEFAULT_WATCH_HISTORY_CAPACITY`, `WatchEvent`, `WatchEventKind`, `WatchHub`, `WatchSubscription` |

### Public Modules

- `pekv::scope` (also exposes `MAX_SCOPE_BYTES = 512`)
- `pekv::acl`
- `pekv::storage` (also exposes `redb_backend`)
- `pekv::lease`
- `pekv::watch`
- `pekv::error`

---

## Module Specifications

### 1. `scope` — Hierarchical Addressing & Wildcard Trie

- **`NameScope`**: Validated `:`-delimited concrete path (for example `sys:room:status`, `ns:app_a:db:scores:uid_42`, `shared:service:events`).
  - Validation rules: UTF-8 length `1..=512` bytes (`MAX_SCOPE_BYTES`); rejects empty strings, leading/trailing `:`, double colons (`::`), dot traversal segments (`.` / `..`), `/`, `\`, `\0`, whitespace, control characters, and `*` inside concrete paths.
  - Implements `FromStr<Err = PekvError>`, `AsRef<str>`, `Display`, `Serialize`, and validating `Deserialize`.
  - Builders & methods: `parse`, `from_segments`, `child(&seg)`, `child_encoded(&raw)`, `as_str`, `segments`, `starts_with_segments`, `to_exact_pattern`, `to_subtree_pattern` (`<scope>:**`).
- **`encode_segment` / `decode_segment`**: Lossless percent-encoding for untrusted segment keys. Escapes reserved characters (`%`, `:`, `*`, `/`, `\`, `0x00..=0x20`, `0x7F`) and **exact** `"."` or `".."` traversal segments while keeping ordinary identifiers such as `v1.0` and `user.name` unescaped.
- **`ScopePattern` & `PatternSegment`**:
  - `PatternSegment::Exact(String)`: Matches an exact single segment.
  - `PatternSegment::SingleWildcard` (`*`): Matches any single segment.
  - `PatternSegment::MultiWildcard` (`**`): Matches zero or more segments.
  - Methods: `parse`, `as_str`, `segments`, `matches(&NameScope)`, `subsumes(&ScopePattern)`, `specificity()`.
- **`ScopeTrie<T>`**: Trie storing pattern-associated values (used by both `AclEngine` and `WatchHub`), providing `new`, `insert`, `retain`, `clear`, and `find_matches(&NameScope)`.

---

### 2. `acl` — Caller Identity, Security Modes, Explainability & Snapshots

- **`CallerId`**:
  - `CallerId::System` (`CallerId::system()`): Privileged host/system actor bypassing all ACL checks.
  - `CallerId::Client(String)` (`CallerId::client(id)`): Named client or tenant identity, formatted as `client:<id>`.
- **`ScopeAction`**: `Read` | `Write` | `Watch` | `Admin`.
- **`SecurityMode`**:
  - `SecurityMode::Open` (default): Permits cross-client `Read` and `Watch` on non-`sys` scopes unless explicitly denied; `Write` and `Admin` remain denied unless explicitly allowed.
  - `SecurityMode::Scoped`: Permits cross-client `Read` and `Watch` **only** under `public_read_prefixes` (default `["shared"]`), keeping client-owned prefixes (e.g., `ns:<id>:**`) strictly isolated without manual deny rules.
  - `SecurityMode::Strict`: Denies all cross-client `Read`, `Write`, `Watch`, and `Admin` unless explicitly allowed.
- **`AclRule` & `RuleEffect`**:
  - `AclRule::allow(caller, pattern, actions)` / `AclRule::deny(caller, pattern, actions)` with optional `.with_priority(i32)`. Passing `caller: None` matches any `CallerId::Client`.
- **`AclEngine`**:
  - Mode & prefix configuration: `security_mode` / `set_security_mode`, `owner_prefixes` / `set_owner_prefixes` (default `["ns", "shared"]`), `public_read_prefixes` / `set_public_read_prefixes` (default `["shared"]`).
  - Rule management: `upsert_rule`, `add_rule`, `remove_rules`, `retain_rules`, `clear_rules`, `list_rules`.
  - Diagnostics: `explain(&caller, &scope, action)` and `explain_pattern(&caller, &pattern, action)` return `AclDecision { allowed, reason: AclDecisionReason }`, identifying whether access matched `SystemCaller`, `ExplicitRule`, `SelfOwnership`, `SystemScopeRestricted`, `OpenModeDefault`, `ScopedModePublicPrefix`, or `DefaultDeny`.
  - Snapshots: `export_snapshot()` / `restore_snapshot(AclSnapshot)` serialize and restore the full mode, prefixes, and rule set cleanly (and `PekvEngine::save_acl_snapshot` / `load_acl_snapshot` persist snapshots under `sys:persist:acl`).
- **Evaluation Precedence (highest to lowest)**:
  1. `CallerId::System` always succeeds.
  2. Best matching explicit `AclRule`, ranked by `((exact_segments, has_no_multi_wildcard, single_wildcards), priority, has_explicit_caller, is_deny)`: narrower rules and explicit `Deny` win ties.
  3. Implicit self-ownership when `action != ScopeAction::Admin` and the scope/pattern begins with `<owner_prefix>:<client_id>`.
  4. `sys:**` scopes (and root wildcard patterns not anchored under a non-`sys` exact prefix) are denied to `CallerId::Client` unless explicitly allowed.
  5. For `Read` / `Watch`: `SecurityMode::Open` allows all non-`sys` scopes; `SecurityMode::Scoped` allows scopes starting with `public_read_prefixes`; otherwise access fails with `PekvError::AccessDenied`.

---

### 3. `storage` — Hot Cache, Sticky Persistence, Limits & Batch CAS

- **Sharded Hot Cache**: Lock-striped concurrent in-memory cache backing `get`, `scan`, `scan_keys`, `count`, and linearizable `scan_with_revision` / `scan_page` snapshots.
- **`PersistenceMode`**:
  - `PersistenceMode::Auto` (default): Preserves persistence when overwriting an existing persistent key (sticky persistence), or infers via `is_persistent_scope(&scope)` on new keys.
  - `PersistenceMode::Persistent`: Forces persistence in `KvBackend` regardless of scope naming conventions.
  - `PersistenceMode::Volatile`: Forces in-memory storage and deletes any prior persisted record from `KvBackend`.
- **`is_persistent_scope(scope: &NameScope) -> bool`**: Returns `true` for `<prefix>:<id>:db:...`, `sys:persist:...`, `persist:...`, and `db:...` scopes; returns `false` for all other scopes.
- **`StorageLimits` / `EngineConfig`**:
  - `max_value_bytes: Option<usize>` rejects values exceeding the serialized JSON byte bound with `PekvError::LimitExceeded`.
  - `max_keys: Option<usize>` caps total distinct cached keys (allowing overwrites of existing keys when at capacity).
- **`BatchWriteOp` & `StorageEngine`**:
  - `BatchWriteOp::put(scope, value)` and `BatchWriteOp::cas(scope, expected_mod_revision, value)` (with optional `.with_persistence(...)`) execute atomically under a single `write_guard` lock and commit mixed persistent writes/deletes through `KvBackend::apply_batch`.
  - Built-in backends: `MemoryKvBackend` (`is_blocking() == false`) and `RedbKvBackend` (`DEFAULT_REDB_KV_TABLE = "pekv_kv"`, `is_blocking() == true`).

---

### 4. `lease` — Ephemeral Key Lifecycles, Ownership & Conflict Safety

- **`LeaseId(pub u64)`** and **`LeaseGrant { lease_id, ttl_ms, granted_at_ms }`**.
- **`LeaseConflict` Protection**: `put_with_lease` rejects both persistent scopes (`is_persistent_scope(&scope) == true`) and existing persistent keys (`record.persistent == true`) with `PekvError::LeaseConflict`, preventing deleted or leased keys from resurrecting old persisted values on restart.
- **Ownership & ACL Enforcement**: Leases are scoped to the granting `CallerId`; cross-client `keep_alive_lease`, `put_with_lease`, and `revoke_lease` fail with `PekvError::AccessDenied` (unless called by `CallerId::System`), and `revoke_lease` also verifies `ScopeAction::Write` on all bound keys.
- **`LeaseManager`**: `grant_lease(owner, ttl)`, `keep_alive(&caller, lease_id)`, `put_with_lease`, `revoke_lease`, `reap_expired_leases()`, and `spawn_lease_reaper(interval, cancel)`.

---

### 5. `watch` — Trie-Routed Watch Bus & Slow-Consumer Lag Recovery

- **`WatchEventKind`**: `Put` | `Delete` | `Publish`.
- **`WatchEvent`**: Carries `revision`, `kind`, `scope`, `value`, `prev_value`, `mod_revision`, `lease`, `caller`, and `timestamp_ms`.
- **`WatchHub`** (default history ring buffer `DEFAULT_WATCH_HISTORY_CAPACITY = 4096`):
  - **Trie-Indexed Dispatch**: Active subscriptions are indexed in `ScopeTrie`, avoiding linear O(subscribers) scanning on unrelated mutations or publishes.
  - **`start_revision: Option<u64>`**:
    - `Some(rev)`: Validates `rev` against `compacted_before_rev` (returning `PekvError::RevisionCompacted` if `rev > 0 && rev < compacted_before_rev`), replays matching ACL-authorized historical events with `event.revision >= rev` (inclusive), and transitions seamlessly to live delivery.
    - `None`: Streams only live events emitted after subscription registration.
  - **Gapless Lag Recovery**: If a slow consumer overflows its per-subscriber buffer (`watch_channel_capacity`), `WatchSubscription::next()` / `try_next()` automatically recovers missed revisions `[last_seen_revision + 1 ..]` from the `WatchHub` ring buffer. If the lag exceeds ring-buffer eviction, the subscription returns `Some(Err(PekvError::RevisionCompacted { .. }))` and terminates cleanly so the client can resynchronize via `scan_with_revision`.
- **`WatchSubscription`**: Returns `Option<Result<WatchEvent, PekvError>>` from `next()` and `try_next()`, and unregisters itself from `ScopeTrie` on `Drop`.

---

## `PekvEngine` API Reference

| Group | Signature | Required Action | Notes |
| --- | --- | --- | --- |
| **Constructors** | `PekvEngine::new` / `with_config` / `in_memory` / `in_memory_with_config` | `None` | In-memory or custom `Arc<dyn KvBackend>` |
| **Constructors (`redb`)** | `PekvEngine::open_redb` / `open_redb_with_config` / `from_redb` / `from_redb_with_config` | `None` | Opens or shares `redb` database |
| **Accessors** | `config(&self)` / `acl(&self)` / `storage(&self)` / `leases(&self)` / `watch_hub(&self)` / `current_revision(&self)` | `None` | Subsystem handles & current revision |
| **Reads** | `get(&self, caller, scope) -> Result<Option<KvRecord>, PekvError>` | `Read` (scope) | Reaps expired leases, reads hot cache |
| **Typed Reads** | `get_as<T>(&self, caller, scope) -> Result<Option<T>, PekvError>` | `Read` (scope) | Reads & deserializes JSON into `T` |
| **Scans** | `scan(&self, caller, pattern) -> Result<Vec<KvRecord>, PekvError>` | `Read` (pattern + key) | Clones & sorts authorized records |
| **Key / Count Scans** | `scan_keys` / `count` | `Read` (pattern + key) | Skips payload value cloning |
| **List-Watch Scan** | `scan_with_revision(&self, caller, pattern) -> Result<(Vec<KvRecord>, u64), PekvError>` | `Read` (pattern + key) | Linearizable snapshot `(records, revision)` |
| **Cursor Pagination** | `scan_page(&self, caller, pattern, after, limit) -> Result<ScanPage, PekvError>` | `Read` (pattern + key) | Linearizable paginated slice |
| **Writes** | `put` / `put_persistent` / `put_volatile` / `put_typed<T>` | `Write` (scope) | `put` preserves sticky persistence (`Auto`) |
| **Leased Write** | `put_with_lease(&self, caller, scope, value, lease_id)` | `Write` (scope) | Rejects persistent scopes/keys (`LeaseConflict`) |
| **CAS & Batch Txn** | `compare_and_swap` / `put_batch` / `compare_and_swap_batch` | `Write` (all scopes) | Single-commit atomic multi-key conditional CAS |
| **Deletes** | `delete(&self, caller, scope) -> Result<Option<KvRecord>, PekvError>` | `Write` (scope) | Removes persisted + cached state, emits `Delete` |
| **Pattern Delete** | `delete_matching(&self, caller, pattern) -> Result<Vec<KvRecord>, PekvError>` | `Write` (pattern + key) | Batch backend delete + sorted `Delete` events |
| **Pub/Sub** | `publish(&self, caller, scope, payload) -> Result<u64, PekvError>` | `Write` (scope) | Emits `Publish` without storing KV state |
| **Async Writes** | `put_async` / `put_persistent_async` / `put_volatile_async` / `put_batch_async` / `compare_and_swap_async` / `compare_and_swap_batch_async` / `delete_async` / `delete_matching_async` | `Write` (target) | Offloads to `spawn_blocking` if `backend.is_blocking()` |
| **ACL Persistence** | `save_acl_snapshot(&self)` / `load_acl_snapshot(&self)` | `None` (uses `System`) | Persists/restores `AclSnapshot` at `sys:persist:acl` |
| **Leases** | `grant_lease` / `keep_alive_lease` / `revoke_lease` / `reap_expired_leases` / `spawn_lease_reaper` | Owner (`Write` on revoke) | Lease ownership, ACL verification, & reaper management |
| **Watch** | `watch(&self, caller, pattern, start_revision) -> Result<WatchSubscription, PekvError>` | `Watch` (pattern + key) | Replay from `Some(rev)` or live-only from `None` |

---

## Error Model (`PekvError`)

| Variant | Fields | Typical Trigger |
| --- | --- | --- |
| `InvalidScope` | `{ raw, reason }` | Empty, oversized, traversal, delimiter, or wildcard character in `NameScope` |
| `InvalidPattern` | `{ raw, reason }` | Malformed `ScopePattern` syntax (e.g., partial segment wildcard `*foo`) |
| `AccessDenied` | `{ caller, action, scope }` | `AclEngine` rejects Read/Write/Watch/Admin/Pattern access |
| `CasConflict` | `{ scope, expected, actual }` | `compare_and_swap` or `compare_and_swap_batch` revision mismatch |
| `LeaseConflict` | `{ scope, reason }` | `put_with_lease` called on a persistent scope or existing persistent key |
| `LimitExceeded` | `{ resource, limit, actual }` | Write exceeds `max_value_bytes` or `max_keys` configured in `EngineConfig` |
| `LeaseNotFound` | `{ lease_id }` | Lease ID unknown or already expired |
| `RevisionCompacted` | `{ requested, earliest_available }` | `watch` start revision or lagged consumer fell behind ring buffer eviction |
| `Backend` | `(String)` | Persistent backend or blocking task failure |
| `Serialization` | `(String)` | JSON encoding or decoding failure |

---

## End-to-End Quickstart Example

```rust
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
    // 1. Create a Scoped-mode engine with capacity bounds (use PekvEngine::open_redb_with_config for disk).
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

    // 2. Race-free List-Watch setup (safe even when initial scan is empty).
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

    // 3. Optimistic CAS create + conditional multi-key batch transaction (async wrapper).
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

    // 4. Consume ordered live watch events (`WatchSubscription` returns `Option<Result<WatchEvent, PekvError>>`).
    assert_eq!(sub.next().await.unwrap()?.value, Some(json!(10)));
    assert_eq!(sub.next().await.unwrap()?.value, Some(json!(25)));
    assert_eq!(sub.next().await.unwrap()?.scope, total);

    // 5. Public shared scope readable by bob automatically in `SecurityMode::Scoped`.
    let announcement = NameScope::parse("shared:alice:motd")?;
    engine.put_persistent(&alice, announcement.clone(), json!("hello"))?;
    assert_eq!(
        engine.get(&bob, &announcement)?.unwrap().value,
        json!("hello")
    );

    // 6. Ephemeral leased key with background reaper.
    let cancel = CancellationToken::new();
    let reaper = engine.spawn_lease_reaper(Duration::from_millis(15), cancel.clone());
    let lease = engine.grant_lease(&alice, Duration::from_millis(60));
    let eph = NameScope::parse("tenant:alice:mem:session:token")?;
    let mut eph_sub = engine.watch(&alice, ScopePattern::parse("tenant:alice:mem:session:*")?, None)?;

    engine.put_with_lease(&alice, eph.clone(), json!("active"), lease.lease_id)?;
    assert_eq!(eph_sub.next().await.unwrap()?.kind, WatchEventKind::Put);
    assert_eq!(eph_sub.next().await.unwrap()?.kind, WatchEventKind::Delete);
    assert!(engine.get(&alice, &eph)?.is_none());

    // 7. Ephemeral Pub/Sub broadcast.
    let topic = NameScope::parse("shared:alice:events")?;
    engine.publish(&alice, topic, json!({"ok": true}))?;

    cancel.cancel();
    let _ = reaper.await;
    Ok(())
}
```

---

## Local Verification & Doc Build Commands

```bash
# Run full test suite (with default `redb` feature)
cargo test

# Run tests without `redb` (pure memory / custom backend mode)
cargo test --no-default-features

# Verify README & API documentation examples
cargo test --doc

# Zero-warning Clippy lint check
cargo clippy --all-targets -- -D warnings

# Build strict Rustdoc HTML documentation
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```
