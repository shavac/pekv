# pekv

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

`pekv` is a protocol-agnostic, embedded hierarchical KV state kernel inspired by single-node etcd and Consul semantics, written in pure Rust (Edition 2024).

It combines five orthogonal primitives in one lightweight crate:
- **Hierarchical Scopes & Trie Matching (`scope`)**: Strictly validated `:`-delimited paths, lossless segment encoding, and wildcard pattern matching (`*` and `**`).
- **Dynamic Allow/Deny Access Control (`acl`)**: Unified entry-point authorization by caller identity (`System` / `Client`), action (`Read` / `Write` / `Watch` / `Admin`), rule specificity, and configurable self-ownership prefixes.
- **Dual-Layer Storage & Optimistic Locking (`storage`)**: Sharded in-memory hot cache (`DashMap`) + pluggable persistent backend (`KvBackend`, with built-in in-memory and optional `redb` ACID backends) + global monotonic `Revision`, CAS updates, and atomic batch writes.
- **Leases & Ephemeral Lifecycles (`lease`)**: TTL grant, keep-alive renewal, explicit revocation, and automatic background reaping of expired keys.
- **Revision-Indexed Reactive Watch (`watch`)**: Bounded ring-buffer history + `tokio::sync::broadcast` stream supporting reconnect replay from `start_revision` with seamless handoff to live events.

### Architecture & Safety Guarantees
- **Zero Web or Framework Coupling**: No dependency on `axum`, `http`, `hyper`, `tauri`, or domain-specific protocols; hosts map their own domain concepts onto `NameScope` and custom `KvBackend` implementations.
- **Memory Safety & Lints**: Built with `#![forbid(unsafe_code)]` and `#![warn(missing_docs, missing_debug_implementations)]`.

---

## Installation & Cargo Features

- Crate name: `pekv`
- Version: `0.1.0`
- Rust Edition: `2024`
- License: `MIT OR Apache-2.0`

### Local Dependency

```toml
[dependencies]
pekv = "0.1"

[patch.crates-io]
pekv = { path = "../pekv" }
```

### Feature Flags

| Feature | Enabled by Default | Description |
| --- | :---: | --- |
| `redb` | Yes | Enables embedded ACID persistence via `RedbKvBackend`, `PekvEngine::open_redb`, and `PekvEngine::from_redb` |

For pure in-memory usage or custom `KvBackend` integrations without `redb`:

```toml
[dependencies]
pekv = { path = "../pekv", default-features = false }
```

---

## Public Exports Overview

### Root Re-Exports (`pekv::*`)

| Category | Exported Items |
| --- | --- |
| **Unified Engine** | `PekvEngine` |
| **Error Type** | `PekvError` |
| **Hierarchical Scopes** | `NameScope`, `PatternSegment`, `ScopePattern`, `ScopeTrie`, `encode_segment`, `decode_segment` |
| **Access Control** | `AclEngine`, `AclRule`, `CallerId`, `RuleEffect`, `ScopeAction`, `SecurityMode` |
| **Storage Engine** | `DashMap`, `KvBackend`, `KvRecord`, `MemoryKvBackend`, `StorageEngine`, `is_persistent_scope`, `RedbKvBackend` (`feature = "redb"`), `DEFAULT_REDB_KV_TABLE` (`feature = "redb"`) |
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
  - Key methods: `parse`, `from_segments`, `as_str`, `segments`, `starts_with_segments`, `to_exact_pattern`.
- **`encode_segment` / `decode_segment`**: Lossless percent-encoding for untrusted segment keys (escaping `%`, `:`, `*`, `/`, `\`, `0x00..=0x20`, `0x7F`, `.`, and `..`) so arbitrary identifiers fit safely in one `NameScope` segment.
- **`ScopePattern` & `PatternSegment`**:
  - `PatternSegment::Exact(String)`: Matches an exact single segment.
  - `PatternSegment::SingleWildcard` (`*`): Matches any single segment.
  - `PatternSegment::MultiWildcard` (`**`): Matches zero or more segments.
  - Methods: `parse`, `as_str`, `segments`, `matches(&NameScope)`, `subsumes(&ScopePattern)`, `specificity()`.
- **`ScopeTrie<T>`**: Trie storing pattern-associated values (such as `AclRule`), providing `new`, `insert`, `retain`, `clear`, and `find_matches(&NameScope)`.

---

### 2. `acl` — Caller Identity, Security Modes & Rule Evaluation

- **`CallerId`**:
  - `CallerId::System` (`CallerId::system()`): Privileged host/system actor bypassing all ACL checks.
  - `CallerId::Client(String)` (`CallerId::client(id)`): Named client or tenant identity, formatted as `client:<id>`.
- **`ScopeAction`**: `Read` | `Write` | `Watch` | `Admin`.
- **`SecurityMode`**:
  - `SecurityMode::Open` (default): Permits cross-client `Read` and `Watch` on non-`sys` scopes unless explicitly denied; `Write` and `Admin` remain denied unless explicitly allowed.
  - `SecurityMode::Strict`: Denies all cross-client `Read`, `Write`, `Watch`, and `Admin` unless explicitly allowed.
- **`AclRule` & `RuleEffect`**:
  - `AclRule::allow(caller, pattern, actions)` / `AclRule::deny(caller, pattern, actions)` with optional `.with_priority(i32)`. Passing `caller: None` matches any `CallerId::Client`.
- **`AclEngine`**:
  - Runtime security mode management (`security_mode`, `set_security_mode`) and rule management (`upsert_rule`, `add_rule`, `remove_rules`, `retain_rules`, `clear_rules`, `list_rules`).
  - **Configurable Self-Ownership Prefixes** (`owner_prefixes`, `set_owner_prefixes`, defaulting to `["ns", "shared"]`): Allows any `CallerId::Client(id)` to `Read` / `Write` / `Watch` scopes starting with `<prefix>:<id>` (excluding `Admin`). Hosts can customize prefixes via e.g. `set_owner_prefixes(["tenant", "shared"])`.
- **Evaluation Precedence (highest to lowest)**:
  1. `CallerId::System` always succeeds.
  2. Best matching explicit `AclRule`, ranked by `((exact_segments, has_no_multi_wildcard, single_wildcards), priority, has_explicit_caller, is_deny)`: narrower rules and explicit `Deny` win ties.
  3. Implicit self-ownership when `action != ScopeAction::Admin` and the scope/pattern begins with `<owner_prefix>:<client_id>`.
  4. `sys:**` scopes (and root wildcard patterns not anchored under a non-`sys` exact prefix) are denied to `CallerId::Client` unless explicitly allowed.
  5. In `SecurityMode::Open`, cross-client `Read` and `Watch` are permitted; all other requests fail with `PekvError::AccessDenied`.

---

### 3. `storage` — Hot Cache, Pluggable Backends & Optimistic CAS

- **`DashMap<K, V>`**: 32-shard `parking_lot::RwLock<HashMap<K, V>>` concurrent cache exposing `new`, `with_shards`, `get`, `contains_key`, `insert`, `remove`, `len`, `is_empty`, `clear`, `retain`, and `iter_cloned`.
- **`KvRecord`**:
  ```rust
  pub struct KvRecord {
      pub scope: NameScope,
      pub value: serde_json::Value,
      pub create_revision: u64,
      pub mod_revision: u64,
      pub version: u64,
      pub lease: Option<LeaseId>,
      pub persistent: bool,
      pub updated_at_ms: i64,
  }
  ```
- **`is_persistent_scope(scope: &NameScope) -> bool`**:
  - Returns `true` for `<prefix>:<id>:db:...`, `sys:persist:...`, `persist:...`, and `db:...` scopes (persisted via `KvBackend` + cached in `DashMap`).
  - Returns `false` for all other scopes (e.g., `<prefix>:<id>:mem:...`, `shared:...`), keeping them volatile in-memory only.
- **`KvBackend` Trait**:
  - Required methods: `load_all`, `get`, `put`, `delete`.
  - Overridable batch/metadata hooks: `put_batch`, `delete_batch`, `is_blocking`.
  - Built-in implementations: `MemoryKvBackend` and `RedbKvBackend` (default table `DEFAULT_REDB_KV_TABLE = "pekv_kv"`).
- **`StorageEngine`**:
  - Hydrates `DashMap` and recovers the highest global `Revision` from `backend.load_all()` at startup.
  - Serializes mutations under `mutate_locked` to keep backend I/O, monotonic `Revision`, `DashMap`, and CAS checks (`expected_mod_revision = Some(0)` asserts absence) strictly consistent.
  - `put_batch_records` stages and serializes all records first, commits once via `backend.put_batch`, and updates `Revision` and `DashMap` only after backend commit succeeds.

---

### 4. `lease` — Ephemeral Key Lifecycles

- **`LeaseId(pub u64)`** and **`LeaseGrant { lease_id, ttl_ms, granted_at_ms }`**.
- **`LeaseManager`**:
  - `grant_lease(ttl)`: Issues a new lease (minimum effective TTL of 1 ms).
  - `keep_alive_lease(lease_id)`: Extends an active lease by its original TTL (or returns `PekvError::LeaseNotFound`).
  - `put_with_lease(caller, scope, value, lease_id)`: Writes an ephemeral key bound to `lease_id`; overwriting without that lease or deleting directly detaches the binding automatically.
  - `revoke_lease(caller, lease_id)`: Immediately removes all attached keys and emits `WatchEventKind::Delete`.
  - `reap_expired_leases()` / `spawn_lease_reaper(interval, cancel)`: On-demand or background TTL expiration reaping.

---

### 5. `watch` — Revision Replay & Live Broadcast Bus

- **`WatchEventKind`**: `Put` | `Delete` | `Publish`.
- **`WatchEvent`**: Carries `revision`, `kind`, `scope`, `value`, `prev_value`, `mod_revision`, `lease`, `caller`, and `timestamp_ms`.
- **`WatchHub`** (default ring buffer capacity `DEFAULT_WATCH_HISTORY_CAPACITY = 4096`):
  - `emit(event)`: Appends to the bounded ring buffer (advancing `compacted_before_rev` on eviction) and broadcasts to live subscribers.
  - `watch(acl, caller, pattern, start_revision)`:
    - Validates entry permission via `acl.check_pattern_access(&caller, &pattern, ScopeAction::Watch)`.
    - Returns `PekvError::RevisionCompacted { requested, earliest_available }` if `start_revision > 0` falls before `compacted_before_rev`.
    - Collects matching historical events passing per-scope `Watch` ACL into a backlog, then deduplicates against live `broadcast` events using `last_seen_revision`.
  - **`WatchSubscription`**: Exposes `async fn next(&mut self) -> Option<WatchEvent>` and `try_next(&mut self) -> Option<WatchEvent>`.

---

## `PekvEngine` API Reference

| Group | Signature | Notes |
| --- | --- | --- |
| **Constructors** | `PekvEngine::new(backend, security_mode) -> Result<Self, PekvError>` | Uses any custom `Arc<dyn KvBackend>` |
| **Constructors** | `PekvEngine::in_memory(security_mode) -> Self` | Pure in-memory engine |
| **Constructors (`redb`)** | `PekvEngine::open_redb(db_path, security_mode) -> Result<Self, PekvError>` | Opens/creates `redb` database (`0o600` on Unix) |
| **Constructors (`redb`)** | `PekvEngine::from_redb(db, security_mode) -> Result<Self, PekvError>` | Shares an existing `Arc<redb::Database>` |
| **Sub-Engines** | `acl(&self)` / `storage(&self)` / `leases(&self)` / `watch_hub(&self)` | Accesses underlying subsystem `Arc`s |
| **Revision** | `current_revision(&self) -> u64` | Returns current monotonic global revision |
| **Reads** | `get(&self, caller, scope) -> Result<Option<KvRecord>, PekvError>` | `Read` check + lease reap + cache lookup |
| **Reads** | `scan(&self, caller, pattern) -> Result<Vec<KvRecord>, PekvError>` | Entry + per-key `Read` check, sorted by scope |
| **Writes** | `put(&self, caller, scope, value) -> Result<KvRecord, PekvError>` | Persistence determined by `is_persistent_scope` |
| **Writes** | `put_persistent(&self, caller, scope, value) -> Result<KvRecord, PekvError>` | Forces persistent backend write |
| **Writes** | `put_volatile(&self, caller, scope, value) -> Result<KvRecord, PekvError>` | Forces volatile in-memory write |
| **Atomic Batch** | `put_batch(&self, caller, entries) -> Result<Vec<KvRecord>, PekvError>` | All-or-nothing ACL check + single backend batch commit |
| **Leased Write** | `put_with_lease(&self, caller, scope, value, lease_id) -> Result<KvRecord, PekvError>` | Binds ephemeral in-memory entry to `lease_id` |
| **Optimistic CAS** | `compare_and_swap(&self, caller, scope, expected_mod_revision, new_value) -> Result<KvRecord, PekvError>` | `Some(0)` asserts key absence; `Some(rev)` matches `mod_revision`; `None` overwrites |
| **Deletes** | `delete(&self, caller, scope) -> Result<Option<KvRecord>, PekvError>` | Removes key and emits `Delete` if present |
| **Prefix Delete** | `delete_prefix(&self, caller, pattern) -> Result<Vec<KvRecord>, PekvError>` | `Write` check + deletes matching keys |
| **Pub/Sub** | `publish(&self, caller, scope, payload) -> Result<u64, PekvError>` | Advances revision and emits `Publish` without storing KV state |
| **Leases** | `grant_lease(ttl)` / `keep_alive_lease(lease_id)` / `revoke_lease(caller, lease_id)` / `reap_expired_leases()` / `spawn_lease_reaper(interval, cancel)` | Manages ephemeral lease lifecycles |
| **Watch** | `watch(&self, caller, pattern, start_revision) -> Result<WatchSubscription, PekvError>` | Replays history and streams authorized live events |

---

## Error Model (`PekvError`)

| Variant | Fields | Typical Trigger |
| --- | --- | --- |
| `InvalidScope` | `{ raw, reason }` | Empty, oversized, traversal, delimiter, or wildcard character in `NameScope` |
| `InvalidPattern` | `{ raw, reason }` | Malformed `ScopePattern` syntax (e.g., partial segment wildcard `*foo`) |
| `AccessDenied` | `{ caller, action, scope }` | `AclEngine` rejects Read/Write/Watch/Admin/Pattern access |
| `CasConflict` | `{ scope, expected, actual }` | `compare_and_swap` revision mismatch or create-only assertion failure |
| `LeaseNotFound` | `{ lease_id }` | Lease ID unknown or already expired |
| `RevisionCompacted` | `{ requested, earliest_available }` | Requested `start_revision` was evicted from watch ring buffer |
| `Backend` | `(String)` | Persistent backend open/read/write/commit failure |
| `Serialization` | `(String)` | JSON encoding or decoding failure |

---

## End-to-End Quickstart Example

```rust
use pekv::{
    AclRule, CallerId, NameScope, PekvEngine, PekvError, ScopeAction, ScopePattern, SecurityMode,
    WatchEventKind,
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), PekvError> {
    // 1. Create a Strict-mode in-memory engine (use PekvEngine::open_redb for disk persistence).
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Strict));
    let alice = CallerId::client("alice");
    let bob = CallerId::client("bob");

    // 2. Alice writes under her owned namespace (`ns:alice:...`).
    let score = NameScope::parse("ns:alice:db:scores:u1")?;
    let r1 = engine.put(&alice, score.clone(), json!(10))?;

    // 3. Strict mode blocks cross-client reads until explicitly granted.
    assert!(matches!(
        engine.get(&bob, &score),
        Err(PekvError::AccessDenied { .. })
    ));
    let watch_pat = ScopePattern::parse("ns:alice:db:scores:*")?;
    engine.acl().upsert_rule(AclRule::allow(
        Some(bob.clone()),
        watch_pat.clone(),
        vec![ScopeAction::Read, ScopeAction::Watch],
    ));

    // 4. Optimistic CAS update.
    let r2 = engine.compare_and_swap(&alice, score.clone(), Some(r1.mod_revision), json!(25))?;
    assert!(r2.mod_revision > r1.mod_revision);

    // 5. Replay from revision 1, then stream live events seamlessly.
    let mut sub = engine.watch(&bob, watch_pat, Some(1))?;
    assert_eq!(sub.next().await.unwrap().value, Some(json!(10)));
    assert_eq!(sub.next().await.unwrap().value, Some(json!(25)));

    // 6. Atomic multi-key batch write.
    let batch_k1 = NameScope::parse("ns:alice:db:batch:k1")?;
    let batch_k2 = NameScope::parse("ns:alice:mem:batch:k2")?;
    engine.put_batch(&alice, vec![(batch_k1, json!(1)), (batch_k2, json!(2))])?;

    // 7. Ephemeral key bound to a lease with automatic background reaping.
    let cancel = CancellationToken::new();
    let reaper = engine.spawn_lease_reaper(Duration::from_millis(20), cancel.clone());
    let lease = engine.grant_lease(Duration::from_millis(50));
    let eph = NameScope::parse("ns:alice:mem:session:token")?;
    let mut eph_sub = engine.watch(&alice, ScopePattern::parse("ns:alice:mem:session:*")?, None)?;

    engine.put_with_lease(&alice, eph.clone(), json!("active"), lease.lease_id)?;
    assert_eq!(eph_sub.next().await.unwrap().kind, WatchEventKind::Put);
    assert_eq!(eph_sub.next().await.unwrap().kind, WatchEventKind::Delete);
    assert!(engine.get(&alice, &eph)?.is_none());

    // 8. Ephemeral Pub/Sub broadcast.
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
cargo test --offline --manifest-path ../pekv/Cargo.toml

# Run tests without `redb` (pure memory / custom backend mode)
cargo test --offline --manifest-path ../pekv/Cargo.toml --no-default-features

# Zero-warning Clippy lint check
cargo clippy --offline --manifest-path ../pekv/Cargo.toml --all-targets -- -D warnings

# Build strict Rustdoc HTML documentation
RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps --manifest-path ../pekv/Cargo.toml
```
