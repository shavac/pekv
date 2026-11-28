# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-28

### Added

- **Hierarchical scopes & trie matching (`pekv::scope`)**: `NameScope` (`:`-delimited paths up to 512 bytes, traversal rejection, `child`, `child_encoded`, `to_subtree_pattern`), `encode_segment` / `decode_segment` (preserving dots in ordinary identifiers while escaping `.` / `..`), `ScopePattern` (`*` / `**`), and `ScopeTrie<T>`.
- **Access control (`pekv::acl`)**: `CallerId` (`System` / `Client`), `SecurityMode` (`Open` / `Scoped` / `Strict`), configurable `owner_prefixes` and `public_read_prefixes`, dynamic `AclRule` specificity ordering, `explain()` / `explain_pattern()` diagnostics, and serializable `AclSnapshot` persistence (`sys:persist:acl`).
- **Dual-layer storage (`pekv::storage`)**: Sharded in-memory hot cache + `KvBackend` abstraction (`MemoryKvBackend` and optional `RedbKvBackend` under the `redb` feature), monotonic `Revision`, sticky `PersistenceMode`, `StorageLimits`, single-key and multi-key conditional `compare_and_swap_batch`, `apply_batch` single-transaction backend commits, cursor pagination (`scan_page`), and `spawn_blocking`-aware `*_async` write helpers.
- **Ephemeral leases (`pekv::lease`)**: `LeaseManager` with owner-verified `grant_lease` / `keep_alive_lease` / `revoke_lease`, persistent-scope conflict protection (`PekvError::LeaseConflict`), and background reaping (`spawn_lease_reaper`).
- **Revision-indexed watch (`pekv::watch`)**: `WatchHub` combining a bounded replay ring buffer with `ScopeTrie`-indexed per-subscriber channels, gapless slow-consumer lag recovery, `PekvError::RevisionCompacted` signaling on eviction, and linearizable `scan_with_revision`.
