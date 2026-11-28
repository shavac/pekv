use crate::acl::{AclEngine, CallerId, ScopeAction};
use crate::error::PekvError;
use crate::lease::LeaseId;
use crate::scope::{NameScope, ScopePattern};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::broadcast;

/// Default bounded capacity of the [`WatchHub`] historical event ring buffer.
pub const DEFAULT_WATCH_HISTORY_CAPACITY: usize = 4096;

/// Kind of mutation or pub/sub notification emitted on [`WatchHub`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WatchEventKind {
    /// Key was created or updated.
    Put,
    /// Key was deleted or expired via lease revocation.
    Delete,
    /// Ephemeral pub/sub message published to a scope.
    Publish,
}

/// Revision-stamped reactive event emitted on key mutations, lease expiration, or topic publishes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WatchEvent {
    /// Global monotonic revision assigned to this event.
    pub revision: u64,
    /// Mutation or publish event kind.
    pub kind: WatchEventKind,
    /// Target scope affected by the event.
    pub scope: NameScope,
    /// Current value or published payload (`None` for deletions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    /// Previous value prior to mutation, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_value: Option<serde_json::Value>,
    /// Key-level modification revision at the time of emission.
    pub mod_revision: u64,
    /// Associated lease identifier for ephemeral keys, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<LeaseId>,
    /// Caller identity that triggered the event.
    pub caller: CallerId,
    /// Event timestamp in Unix epoch milliseconds.
    pub timestamp_ms: i64,
}

struct WatchHistory {
    ring: VecDeque<WatchEvent>,
    capacity: usize,
    compacted_before_rev: u64,
}

/// Revision-indexed reactive Pub/Sub hub combining a bounded RingBuffer for reconnect replay
/// with a `tokio::sync::broadcast` live stream.
pub struct WatchHub {
    history: RwLock<WatchHistory>,
    tx: broadcast::Sender<WatchEvent>,
}

impl std::fmt::Debug for WatchHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.history.read();
        f.debug_struct("WatchHub")
            .field("buffered_events", &guard.ring.len())
            .field("capacity", &guard.capacity)
            .field("compacted_before_rev", &guard.compacted_before_rev)
            .finish()
    }
}

impl Default for WatchHub {
    fn default() -> Self {
        Self::new(DEFAULT_WATCH_HISTORY_CAPACITY, 1024)
    }
}

impl WatchHub {
    /// Construct a [`WatchHub`] with bounded `history_capacity` and live `broadcast_capacity`.
    #[must_use]
    pub fn new(history_capacity: usize, broadcast_capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(broadcast_capacity.max(16));
        Self {
            history: RwLock::new(WatchHistory {
                ring: VecDeque::with_capacity(history_capacity.max(1)),
                capacity: history_capacity.max(1),
                compacted_before_rev: 0,
            }),
            tx,
        }
    }

    /// Record `event` in the bounded RingBuffer and broadcast it to live subscribers atomically
    /// with respect to subscription establishment.
    pub fn emit(&self, event: WatchEvent) {
        let mut guard = self.history.write();
        if guard.ring.len() == guard.capacity
            && let Some(evicted) = guard.ring.pop_front()
        {
            guard.compacted_before_rev = guard.compacted_before_rev.max(evicted.revision + 1);
        }
        guard.ring.push_back(event.clone());
        let _ = self.tx.send(event);
    }

    /// Return the earliest revision still guaranteed not to have been evicted from the ring buffer.
    #[must_use]
    pub fn compacted_before_revision(&self) -> u64 {
        self.history.read().compacted_before_rev
    }

    /// Open a reactive subscription for `pattern`, verifying entry ACL permissions and optionally
    /// replaying historical events starting from `start_revision` (inclusive).
    pub fn watch(
        &self,
        acl: Arc<AclEngine>,
        caller: CallerId,
        pattern: ScopePattern,
        start_revision: Option<u64>,
    ) -> Result<WatchSubscription, PekvError> {
        acl.check_pattern_access(&caller, &pattern, ScopeAction::Watch)?;

        let guard = self.history.read();
        let rx = self.tx.subscribe();

        let mut backlog = VecDeque::new();
        let last_seen_revision = match start_revision {
            Some(start_rev) => {
                if start_rev > 0 && start_rev < guard.compacted_before_rev {
                    return Err(PekvError::RevisionCompacted {
                        requested: start_rev,
                        earliest_available: guard.compacted_before_rev,
                    });
                }
                for ev in &guard.ring {
                    if ev.revision >= start_rev
                        && pattern.matches(&ev.scope)
                        && acl
                            .check_access(&caller, &ev.scope, ScopeAction::Watch)
                            .is_ok()
                    {
                        backlog.push_back(ev.clone());
                    }
                }
                guard
                    .ring
                    .back()
                    .map_or(start_rev.saturating_sub(1), |ev| ev.revision)
            }
            None => guard.ring.back().map_or(0, |ev| ev.revision),
        };

        Ok(WatchSubscription {
            acl,
            caller,
            pattern,
            backlog,
            last_seen_revision,
            rx,
        })
    }
}

/// Active subscription stream yielding replayed backlog events followed by live updates.
pub struct WatchSubscription {
    acl: Arc<AclEngine>,
    caller: CallerId,
    pattern: ScopePattern,
    backlog: VecDeque<WatchEvent>,
    last_seen_revision: u64,
    rx: broadcast::Receiver<WatchEvent>,
}

impl std::fmt::Debug for WatchSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchSubscription")
            .field("caller", &self.caller)
            .field("pattern", &self.pattern)
            .field("backlog_len", &self.backlog.len())
            .field("last_seen_revision", &self.last_seen_revision)
            .finish()
    }
}

impl WatchSubscription {
    /// Receive the next authorized event matching the subscribed [`ScopePattern`],
    /// returning `None` when the underlying hub is dropped.
    pub async fn next(&mut self) -> Option<WatchEvent> {
        if let Some(ev) = self.backlog.pop_front() {
            return Some(ev);
        }

        loop {
            match self.rx.recv().await {
                Ok(ev) => {
                    if ev.revision <= self.last_seen_revision {
                        continue;
                    }
                    self.last_seen_revision = ev.revision;
                    if !self.pattern.matches(&ev.scope) {
                        continue;
                    }
                    if self
                        .acl
                        .check_access(&self.caller, &ev.scope, ScopeAction::Watch)
                        .is_err()
                    {
                        continue;
                    }
                    return Some(ev);
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    log::warn!(
                        "pekv WatchSubscription for '{}' lagged by {} event(s)",
                        self.caller,
                        skipped
                    );
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// Try to retrieve the next already-buffered event without awaiting.
    pub fn try_next(&mut self) -> Option<WatchEvent> {
        if let Some(ev) = self.backlog.pop_front() {
            return Some(ev);
        }
        loop {
            match self.rx.try_recv() {
                Ok(ev) => {
                    if ev.revision <= self.last_seen_revision {
                        continue;
                    }
                    self.last_seen_revision = ev.revision;
                    if !self.pattern.matches(&ev.scope) {
                        continue;
                    }
                    if self
                        .acl
                        .check_access(&self.caller, &ev.scope, ScopeAction::Watch)
                        .is_err()
                    {
                        continue;
                    }
                    return Some(ev);
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::SecurityMode;
    use serde_json::json;

    fn sample_event(rev: u64, scope: &str, val: serde_json::Value) -> WatchEvent {
        WatchEvent {
            revision: rev,
            kind: WatchEventKind::Put,
            scope: NameScope::parse(scope).unwrap(),
            value: Some(val),
            prev_value: None,
            mod_revision: rev,
            lease: None,
            caller: CallerId::client("alice"),
            timestamp_ms: 1700000000 + rev as i64,
        }
    }

    #[tokio::test]
    async fn test_watch_ringbuffer_replay_live_handoff_and_compaction() {
        let acl = Arc::new(AclEngine::new(SecurityMode::Open));
        let hub = WatchHub::new(3, 16);

        hub.emit(sample_event(1, "ns:alice:mem:s:k1", json!(1)));
        hub.emit(sample_event(2, "ns:alice:mem:s:k2", json!(2)));
        hub.emit(sample_event(3, "ns:alice:mem:s:k3", json!(3)));
        // Evicts rev 1 -> compacted_before_rev = 2
        hub.emit(sample_event(4, "ns:alice:mem:s:k4", json!(4)));

        let bob = CallerId::client("bob");
        let pat = ScopePattern::parse("ns:alice:mem:s:*").unwrap();

        // Revision 1 was compacted -> RevisionCompacted error
        let err = hub
            .watch(acl.clone(), bob.clone(), pat.clone(), Some(1))
            .expect_err("rev 1 should be compacted");
        assert_eq!(
            err,
            PekvError::RevisionCompacted {
                requested: 1,
                earliest_available: 2
            }
        );

        // Start from rev 3 -> replays 3 and 4, then receives live rev 5 without duplicates
        let mut sub = hub.watch(acl, bob, pat, Some(3)).unwrap();
        let e3 = sub.next().await.unwrap();
        let e4 = sub.next().await.unwrap();
        assert_eq!(e3.revision, 3);
        assert_eq!(e4.revision, 4);

        hub.emit(sample_event(5, "ns:alice:mem:s:k5", json!(5)));
        let e5 = sub.next().await.unwrap();
        assert_eq!(e5.revision, 5);
        assert_eq!(e5.value, Some(json!(5)));
    }
}
