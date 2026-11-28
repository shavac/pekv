use crate::acl::{AclEngine, CallerId, ScopeAction};
use crate::error::PekvError;
use crate::lease::LeaseId;
use crate::scope::{NameScope, ScopePattern, ScopeTrie};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::{Notify, mpsc};

/// Default bounded capacity of the [`WatchHub`] historical event ring buffer.
pub const DEFAULT_WATCH_HISTORY_CAPACITY: usize = 4096;

/// Kind of mutation or pub/sub notification emitted on [`WatchHub`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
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
#[non_exhaustive]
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

impl WatchEvent {
    /// Construct a new [`WatchEvent`] with `mod_revision` defaulting to `revision`.
    #[must_use]
    pub fn new(
        revision: u64,
        kind: WatchEventKind,
        scope: NameScope,
        caller: CallerId,
        timestamp_ms: i64,
    ) -> Self {
        Self {
            revision,
            kind,
            scope,
            value: None,
            prev_value: None,
            mod_revision: revision,
            lease: None,
            caller,
            timestamp_ms,
        }
    }

    /// Set the current value or published payload on this event.
    #[must_use]
    pub fn with_value(mut self, value: Option<serde_json::Value>) -> Self {
        self.value = value;
        self
    }

    /// Set the previous value prior to mutation on this event.
    #[must_use]
    pub fn with_prev_value(mut self, prev_value: Option<serde_json::Value>) -> Self {
        self.prev_value = prev_value;
        self
    }

    /// Override `mod_revision` if different from `revision`.
    #[must_use]
    pub fn with_mod_revision(mut self, mod_revision: u64) -> Self {
        self.mod_revision = mod_revision;
        self
    }

    /// Attach an ephemeral [`LeaseId`] to this event.
    #[must_use]
    pub fn with_lease(mut self, lease: Option<LeaseId>) -> Self {
        self.lease = lease;
        self
    }
}

struct WatchHistory {
    ring: VecDeque<WatchEvent>,
    capacity: usize,
    compacted_before_rev: u64,
}

struct SubscriberSlot {
    id: u64,
    tx: mpsc::Sender<WatchEvent>,
    lagged: Arc<AtomicBool>,
    wake: Arc<Notify>,
}

struct WatchRouter {
    next_id: u64,
    trie: ScopeTrie<Arc<SubscriberSlot>>,
}

/// Revision-indexed reactive Pub/Sub hub combining a bounded RingBuffer for reconnect replay
/// and lag recovery with [`ScopeTrie`]-indexed per-subscriber channels.
pub struct WatchHub {
    history: Arc<RwLock<WatchHistory>>,
    router: Arc<RwLock<WatchRouter>>,
    channel_capacity: usize,
}

impl std::fmt::Debug for WatchHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.history.read();
        f.debug_struct("WatchHub")
            .field("buffered_events", &guard.ring.len())
            .field("capacity", &guard.capacity)
            .field("compacted_before_rev", &guard.compacted_before_rev)
            .field("channel_capacity", &self.channel_capacity)
            .finish()
    }
}

impl Default for WatchHub {
    fn default() -> Self {
        Self::new(DEFAULT_WATCH_HISTORY_CAPACITY, 1024)
    }
}

impl WatchHub {
    /// Construct a [`WatchHub`] with bounded `history_capacity` and per-subscriber `channel_capacity`.
    #[must_use]
    pub fn new(history_capacity: usize, channel_capacity: usize) -> Self {
        Self {
            history: Arc::new(RwLock::new(WatchHistory {
                ring: VecDeque::with_capacity(history_capacity.max(1)),
                capacity: history_capacity.max(1),
                compacted_before_rev: 0,
            })),
            router: Arc::new(RwLock::new(WatchRouter {
                next_id: 1,
                trie: ScopeTrie::new(),
            })),
            channel_capacity: channel_capacity.max(1),
        }
    }

    /// Record `event` in the bounded RingBuffer and route it via [`ScopeTrie`] to matching subscribers
    /// atomically with respect to subscription establishment.
    pub fn emit(&self, event: WatchEvent) {
        // Lock ordering: ALWAYS acquire `history` before `router`.
        let mut guard = self.history.write();
        if guard.ring.len() == guard.capacity
            && let Some(evicted) = guard.ring.pop_front()
        {
            guard.compacted_before_rev = guard.compacted_before_rev.max(evicted.revision + 1);
        }
        guard.ring.push_back(event.clone());

        let closed_ids = {
            let router = self.router.read();
            let matched = router.trie.find_matches(&event.scope);
            let mut closed_ids = Vec::new();
            for slot in matched {
                if slot.lagged.load(Ordering::Acquire) {
                    slot.wake.notify_one();
                    continue;
                }
                match slot.tx.try_send(event.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        slot.lagged.store(true, Ordering::Release);
                        slot.wake.notify_one();
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        closed_ids.push(slot.id);
                    }
                }
            }
            closed_ids
        };

        if !closed_ids.is_empty() {
            let mut router = self.router.write();
            let dead: HashSet<u64> = closed_ids.into_iter().collect();
            router.trie.retain(|slot| !dead.contains(&slot.id));
        }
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

        // Lock ordering: hold `history.read()` while registering into `router.write()` so no event
        // can fall in the gap between history replay and live trie registration.
        let guard = self.history.read();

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

        let (tx, rx) = mpsc::channel(self.channel_capacity);
        let lagged = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Notify::new());

        let sub_id = {
            let mut router = self.router.write();
            let id = router.next_id;
            router.next_id += 1;
            let slot = Arc::new(SubscriberSlot {
                id,
                tx,
                lagged: Arc::clone(&lagged),
                wake: Arc::clone(&wake),
            });
            router.trie.insert(&pattern, slot);
            id
        };

        Ok(WatchSubscription {
            sub_id,
            acl,
            caller,
            pattern,
            history: Arc::clone(&self.history),
            router: Arc::downgrade(&self.router),
            backlog,
            last_seen_revision,
            rx,
            lagged,
            wake,
            closed: false,
        })
    }
}

/// Active subscription stream yielding replayed backlog events followed by live updates,
/// with automatic ring-buffer lag recovery and explicit [`PekvError::RevisionCompacted`] signaling
/// if a slow consumer falls behind eviction.
pub struct WatchSubscription {
    sub_id: u64,
    acl: Arc<AclEngine>,
    caller: CallerId,
    pattern: ScopePattern,
    history: Arc<RwLock<WatchHistory>>,
    router: Weak<RwLock<WatchRouter>>,
    backlog: VecDeque<WatchEvent>,
    last_seen_revision: u64,
    rx: mpsc::Receiver<WatchEvent>,
    lagged: Arc<AtomicBool>,
    wake: Arc<Notify>,
    closed: bool,
}

impl Drop for WatchSubscription {
    fn drop(&mut self) {
        if let Some(router) = self.router.upgrade() {
            let mut guard = router.write();
            guard.trie.retain(|slot| slot.id != self.sub_id);
        }
    }
}

impl std::fmt::Debug for WatchSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchSubscription")
            .field("sub_id", &self.sub_id)
            .field("caller", &self.caller)
            .field("pattern", &self.pattern)
            .field("backlog_len", &self.backlog.len())
            .field("last_seen_revision", &self.last_seen_revision)
            .field("closed", &self.closed)
            .finish()
    }
}

impl WatchSubscription {
    fn accept_live_event(&mut self, ev: WatchEvent) -> Option<WatchEvent> {
        if ev.revision <= self.last_seen_revision {
            return None;
        }
        self.last_seen_revision = ev.revision;
        if !self.pattern.matches(&ev.scope) {
            return None;
        }
        if self
            .acl
            .check_access(&self.caller, &ev.scope, ScopeAction::Watch)
            .is_err()
        {
            return None;
        }
        Some(ev)
    }

    fn recover_from_lag(&mut self) -> Result<(), PekvError> {
        let guard = self.history.read();
        let resume_from = self.last_seen_revision + 1;
        if resume_from < guard.compacted_before_rev {
            self.closed = true;
            return Err(PekvError::RevisionCompacted {
                requested: resume_from,
                earliest_available: guard.compacted_before_rev,
            });
        }
        // Clear lag flag and drain partially stale channel items while holding `history.read()`,
        // so subsequent `emit()` writes with `revision > ring.back` enqueue sequentially.
        self.lagged.store(false, Ordering::Release);
        while self.rx.try_recv().is_ok() {}

        for ev in &guard.ring {
            if ev.revision >= resume_from
                && self.pattern.matches(&ev.scope)
                && self
                    .acl
                    .check_access(&self.caller, &ev.scope, ScopeAction::Watch)
                    .is_ok()
            {
                self.backlog.push_back(ev.clone());
            }
        }
        if let Some(last) = guard.ring.back() {
            self.last_seen_revision = self.last_seen_revision.max(last.revision);
        }
        Ok(())
    }

    /// Receive the next authorized event matching the subscribed [`ScopePattern`],
    /// recovering from slow-consumer channel overflow via the ring buffer when possible,
    /// returning `Some(Err(PekvError::RevisionCompacted { .. }))` if missed events were evicted,
    /// and `None` once the hub shuts down or after an unrecoverable compaction error.
    pub async fn next(&mut self) -> Option<Result<WatchEvent, PekvError>> {
        let wake = Arc::clone(&self.wake);
        loop {
            if let Some(ev) = self.backlog.pop_front() {
                return Some(Ok(ev));
            }
            if self.closed {
                return None;
            }

            let notified = wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.lagged.load(Ordering::Acquire) {
                if let Err(err) = self.recover_from_lag() {
                    return Some(Err(err));
                }
                continue;
            }

            tokio::select! {
                () = &mut notified => continue,
                maybe_ev = self.rx.recv() => match maybe_ev {
                    Some(ev) => {
                        if let Some(accepted) = self.accept_live_event(ev) {
                            return Some(Ok(accepted));
                        }
                    }
                    None => {
                        if self.lagged.load(Ordering::Acquire)
                            && let Err(err) = self.recover_from_lag()
                        {
                            return Some(Err(err));
                        }
                        self.closed = true;
                        if let Some(ev) = self.backlog.pop_front() {
                            return Some(Ok(ev));
                        }
                        return None;
                    }
                }
            }
        }
    }

    /// Try to retrieve the next already-buffered event (or ring-recovered event) without awaiting.
    pub fn try_next(&mut self) -> Option<Result<WatchEvent, PekvError>> {
        loop {
            if let Some(ev) = self.backlog.pop_front() {
                return Some(Ok(ev));
            }
            if self.closed {
                return None;
            }
            if self.lagged.load(Ordering::Acquire) {
                if let Err(err) = self.recover_from_lag() {
                    return Some(Err(err));
                }
                continue;
            }
            match self.rx.try_recv() {
                Ok(ev) => {
                    if let Some(accepted) = self.accept_live_event(ev) {
                        return Some(Ok(accepted));
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    if self.lagged.load(Ordering::Acquire) {
                        continue;
                    }
                    return None;
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    if self.lagged.load(Ordering::Acquire)
                        && let Err(err) = self.recover_from_lag()
                    {
                        return Some(Err(err));
                    }
                    self.closed = true;
                    return self.backlog.pop_front().map(Ok);
                }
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
        let e3 = sub.next().await.unwrap().unwrap();
        let e4 = sub.next().await.unwrap().unwrap();
        assert_eq!(e3.revision, 3);
        assert_eq!(e4.revision, 4);

        hub.emit(sample_event(5, "ns:alice:mem:s:k5", json!(5)));
        let e5 = sub.next().await.unwrap().unwrap();
        assert_eq!(e5.revision, 5);
        assert_eq!(e5.value, Some(json!(5)));
    }

    #[tokio::test]
    async fn test_watch_slow_consumer_lag_recovery_and_compaction_error() {
        let acl = Arc::new(AclEngine::new(SecurityMode::Open));
        let bob = CallerId::client("bob");
        let pat = ScopePattern::parse("ns:alice:mem:stream:*").unwrap();

        // Ring buffer holds 64 events while per-subscriber channel capacity is 16
        let hub = WatchHub::new(64, 16);
        let mut sub = hub
            .watch(acl.clone(), bob.clone(), pat.clone(), None)
            .unwrap();

        // Emit 24 events before polling (exceeds mpsc capacity 16, fits inside ring capacity 64)
        for rev in 1..=24u64 {
            hub.emit(sample_event(
                rev,
                &format!("ns:alice:mem:stream:k{}", rev),
                json!(rev),
            ));
        }

        // Seamless recovery from RingBuffer delivers every revision 1..=24 without gaps
        for expected in 1..=24u64 {
            let ev = sub.next().await.unwrap().unwrap();
            assert_eq!(ev.revision, expected);
        }

        // Next live event 25 still flows cleanly
        hub.emit(sample_event(25, "ns:alice:mem:stream:k25", json!(25)));
        assert_eq!(sub.next().await.unwrap().unwrap().revision, 25);

        // Now overflow BOTH the mpsc channel (16) AND ring buffer (64) while sub stalls
        for rev in 26..=100u64 {
            hub.emit(sample_event(
                rev,
                &format!("ns:alice:mem:stream:k{}", rev),
                json!(rev),
            ));
        }
        let err = sub.next().await.unwrap().unwrap_err();
        assert!(matches!(
            err,
            PekvError::RevisionCompacted { requested: 26, .. }
        ));
        assert!(sub.next().await.is_none());

        // Dropping subscriber cleans router, dropping hub closes waiting subscriber
        let mut sub2 = hub.watch(acl, bob, pat, None).unwrap();
        drop(hub);
        assert!(sub2.next().await.is_none());
    }
}
