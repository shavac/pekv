use crate::acl::{CallerId, ScopeAction};
use crate::error::PekvError;
use crate::scope::NameScope;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Unique identifier for a lease governing ephemeral keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseId(pub u64);

impl fmt::Display for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Metadata returned when granting or refreshing a lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LeaseGrant {
    /// Assigned lease identifier.
    pub lease_id: LeaseId,
    /// Effective time-to-live in milliseconds.
    pub ttl_ms: u64,
    /// Grant or renewal timestamp in Unix epoch milliseconds.
    pub granted_at_ms: i64,
}

struct LeaseEntry {
    owner: CallerId,
    ttl: Duration,
    expires_at: Instant,
    keys: HashSet<NameScope>,
}

/// Thread-safe lease registry tracking ownership, TTLs, and attached ephemeral scopes.
pub struct LeaseManager {
    next_id: AtomicU64,
    leases: Mutex<HashMap<LeaseId, LeaseEntry>>,
}

impl fmt::Debug for LeaseManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseManager")
            .field("active_count", &self.leases.lock().len())
            .finish()
    }
}

impl Default for LeaseManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseManager {
    /// Construct a new empty [`LeaseManager`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            leases: Mutex::new(HashMap::new()),
        }
    }

    /// Create a new lease owned by `owner` that expires after `ttl` unless kept alive or revoked.
    #[must_use]
    pub fn grant_lease(&self, owner: CallerId, ttl: Duration) -> LeaseGrant {
        let id = LeaseId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let effective_ttl = ttl.max(Duration::from_millis(1));
        let now = Instant::now();
        let entry = LeaseEntry {
            owner,
            ttl: effective_ttl,
            expires_at: now + effective_ttl,
            keys: HashSet::new(),
        };
        self.leases.lock().insert(id, entry);
        LeaseGrant {
            lease_id: id,
            ttl_ms: u64::try_from(effective_ttl.as_millis()).unwrap_or(u64::MAX),
            granted_at_ms: crate::now_unix_ms(),
        }
    }

    /// Renew an active lease's expiration deadline by its original TTL after checking ownership.
    pub fn keep_alive(
        &self,
        caller: &CallerId,
        lease_id: LeaseId,
    ) -> Result<LeaseGrant, PekvError> {
        let now = Instant::now();
        let mut guard = self.leases.lock();
        let Some(entry) = guard.get_mut(&lease_id) else {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        };
        if now >= entry.expires_at {
            // Leave expired entry intact so `collect_expired` still reaps attached keys.
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        }
        if !matches!(caller, CallerId::System) && &entry.owner != caller {
            return Err(PekvError::AccessDenied {
                caller: caller.to_string(),
                action: ScopeAction::Write.to_string(),
                scope: format!("lease:{}", lease_id),
            });
        }
        entry.expires_at = now + entry.ttl;
        Ok(LeaseGrant {
            lease_id,
            ttl_ms: u64::try_from(entry.ttl.as_millis()).unwrap_or(u64::MAX),
            granted_at_ms: crate::now_unix_ms(),
        })
    }

    /// Bind an ephemeral [`NameScope`] to an active lease owned by `caller` (or `System`).
    pub fn attach_key(
        &self,
        caller: &CallerId,
        lease_id: LeaseId,
        scope: NameScope,
    ) -> Result<(), PekvError> {
        let now = Instant::now();
        let mut guard = self.leases.lock();
        let Some(entry) = guard.get_mut(&lease_id) else {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        };
        if now >= entry.expires_at {
            // Leave expired entry intact so `collect_expired` still reaps attached keys.
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        }
        if !matches!(caller, CallerId::System) && &entry.owner != caller {
            return Err(PekvError::AccessDenied {
                caller: caller.to_string(),
                action: ScopeAction::Write.to_string(),
                scope: format!("lease:{}", lease_id),
            });
        }
        entry.keys.insert(scope);
        Ok(())
    }

    /// Unbind a key from a lease (e.g., when overwritten without lease or deleted directly).
    pub fn detach_key(&self, lease_id: LeaseId, scope: &NameScope) {
        let mut guard = self.leases.lock();
        if let Some(entry) = guard.get_mut(&lease_id) {
            entry.keys.remove(scope);
        }
    }

    /// Return `(owner, sorted_scopes)` for an active lease without removing it.
    pub(crate) fn inspect_active(
        &self,
        lease_id: LeaseId,
        now: Instant,
    ) -> Result<(CallerId, Vec<NameScope>), PekvError> {
        let guard = self.leases.lock();
        let Some(entry) = guard.get(&lease_id) else {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        };
        if now >= entry.expires_at {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        }
        let mut scopes: Vec<NameScope> = entry.keys.iter().cloned().collect();
        scopes.sort();
        Ok((entry.owner.clone(), scopes))
    }

    /// Revoke an active lease and return all attached scopes in deterministic sorted order.
    pub fn revoke_lease(&self, lease_id: LeaseId) -> Result<Vec<NameScope>, PekvError> {
        let mut guard = self.leases.lock();
        let Some(entry) = guard.remove(&lease_id) else {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        };
        let mut scopes: Vec<NameScope> = entry.keys.into_iter().collect();
        scopes.sort();
        Ok(scopes)
    }

    /// Return `true` if at least one tracked lease has `expires_at <= now`.
    #[must_use]
    pub fn has_expired(&self, now: Instant) -> bool {
        let guard = self.leases.lock();
        guard.values().any(|entry| now >= entry.expires_at)
    }

    /// Drain all leases whose `expires_at <= now` and return `(lease_id, sorted_scopes)`.
    #[must_use]
    pub fn collect_expired(&self, now: Instant) -> Vec<(LeaseId, Vec<NameScope>)> {
        let mut guard = self.leases.lock();
        let mut expired_ids: Vec<LeaseId> = guard
            .iter()
            .filter_map(|(id, entry)| (now >= entry.expires_at).then_some(*id))
            .collect();
        expired_ids.sort();
        let mut drained = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(entry) = guard.remove(&id) {
                let mut scopes: Vec<NameScope> = entry.keys.into_iter().collect();
                scopes.sort();
                drained.push((id, scopes));
            }
        }
        drained
    }

    /// Return the count of currently active leases.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.leases.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lease_grant_attach_keepalive_and_expiry() {
        let mgr = LeaseManager::new();
        let alice = CallerId::client("alice");
        let bob = CallerId::client("bob");
        let grant = mgr.grant_lease(alice.clone(), Duration::from_millis(40));
        let k1 = NameScope::parse("ns:alice:mem:ephemeral:a").unwrap();
        mgr.attach_key(&alice, grant.lease_id, k1.clone()).unwrap();
        assert_eq!(mgr.active_count(), 1);

        // Cross-client keep_alive and attach_key must be denied
        assert!(matches!(
            mgr.keep_alive(&bob, grant.lease_id),
            Err(PekvError::AccessDenied { .. })
        ));
        assert!(matches!(
            mgr.attach_key(&bob, grant.lease_id, k1.clone()),
            Err(PekvError::AccessDenied { .. })
        ));

        let kept = mgr.keep_alive(&alice, grant.lease_id).unwrap();
        assert_eq!(kept.lease_id, grant.lease_id);

        // Wait past expiration and verify keep_alive/attach_key fail without dropping keys
        std::thread::sleep(Duration::from_millis(60));
        assert!(matches!(
            mgr.keep_alive(&alice, grant.lease_id),
            Err(PekvError::LeaseNotFound { .. })
        ));
        assert!(matches!(
            mgr.attach_key(
                &alice,
                grant.lease_id,
                NameScope::parse("ns:alice:mem:ephemeral:b").unwrap()
            ),
            Err(PekvError::LeaseNotFound { .. })
        ));
        assert!(mgr.has_expired(Instant::now()));

        let expired = mgr.collect_expired(Instant::now());
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, grant.lease_id);
        assert_eq!(expired[0].1, vec![k1]);
        assert_eq!(mgr.active_count(), 0);
        assert!(mgr.keep_alive(&alice, grant.lease_id).is_err());
    }
}
