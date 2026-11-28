use crate::error::PekvError;
use crate::scope::NameScope;
use chrono::Utc;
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
pub struct LeaseGrant {
    /// Assigned lease identifier.
    pub lease_id: LeaseId,
    /// Effective time-to-live in milliseconds.
    pub ttl_ms: u64,
    /// Grant or renewal timestamp in Unix epoch milliseconds.
    pub granted_at_ms: i64,
}

struct LeaseEntry {
    ttl: Duration,
    expires_at: Instant,
    keys: HashSet<NameScope>,
}

/// Thread-safe lease registry tracking TTLs and attached ephemeral scopes.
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

    /// Create a new lease that expires after `ttl` unless kept alive or revoked.
    #[must_use]
    pub fn grant_lease(&self, ttl: Duration) -> LeaseGrant {
        let id = LeaseId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let effective_ttl = ttl.max(Duration::from_millis(1));
        let now = Instant::now();
        let entry = LeaseEntry {
            ttl: effective_ttl,
            expires_at: now + effective_ttl,
            keys: HashSet::new(),
        };
        self.leases.lock().insert(id, entry);
        LeaseGrant {
            lease_id: id,
            ttl_ms: u64::try_from(effective_ttl.as_millis()).unwrap_or(u64::MAX),
            granted_at_ms: Utc::now().timestamp_millis(),
        }
    }

    /// Renew an active lease's expiration deadline by its original TTL.
    pub fn keep_alive(&self, lease_id: LeaseId) -> Result<LeaseGrant, PekvError> {
        let now = Instant::now();
        let mut guard = self.leases.lock();
        let Some(entry) = guard.get_mut(&lease_id) else {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        };
        if now >= entry.expires_at {
            guard.remove(&lease_id);
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        }
        entry.expires_at = now + entry.ttl;
        Ok(LeaseGrant {
            lease_id,
            ttl_ms: u64::try_from(entry.ttl.as_millis()).unwrap_or(u64::MAX),
            granted_at_ms: Utc::now().timestamp_millis(),
        })
    }

    /// Bind an ephemeral [`NameScope`] to an active lease.
    pub fn attach_key(&self, lease_id: LeaseId, scope: NameScope) -> Result<(), PekvError> {
        let now = Instant::now();
        let mut guard = self.leases.lock();
        let Some(entry) = guard.get_mut(&lease_id) else {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        };
        if now >= entry.expires_at {
            guard.remove(&lease_id);
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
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

    /// Revoke an active lease and return all attached scopes for cascading deletion.
    pub fn revoke_lease(&self, lease_id: LeaseId) -> Result<Vec<NameScope>, PekvError> {
        let mut guard = self.leases.lock();
        let Some(entry) = guard.remove(&lease_id) else {
            return Err(PekvError::LeaseNotFound {
                lease_id: lease_id.0,
            });
        };
        Ok(entry.keys.into_iter().collect())
    }

    /// Drain all leases whose `expires_at <= now` and return `(lease_id, attached_scopes)`.
    #[must_use]
    pub fn collect_expired(&self, now: Instant) -> Vec<(LeaseId, Vec<NameScope>)> {
        let mut guard = self.leases.lock();
        let expired_ids: Vec<LeaseId> = guard
            .iter()
            .filter_map(|(id, entry)| (now >= entry.expires_at).then_some(*id))
            .collect();
        let mut drained = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(entry) = guard.remove(&id) {
                drained.push((id, entry.keys.into_iter().collect()));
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
        let grant = mgr.grant_lease(Duration::from_millis(40));
        let k1 = NameScope::parse("ns:p1:mem:ephemeral:a").unwrap();
        mgr.attach_key(grant.lease_id, k1.clone()).unwrap();
        assert_eq!(mgr.active_count(), 1);

        let kept = mgr.keep_alive(grant.lease_id).unwrap();
        assert_eq!(kept.lease_id, grant.lease_id);

        let future = Instant::now() + Duration::from_secs(1);
        let expired = mgr.collect_expired(future);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, grant.lease_id);
        assert_eq!(expired[0].1, vec![k1]);
        assert_eq!(mgr.active_count(), 0);
        assert!(mgr.keep_alive(grant.lease_id).is_err());
    }
}
