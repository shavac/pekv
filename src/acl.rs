use crate::error::PekvError;
use crate::scope::{NameScope, PatternSegment, ScopePattern, ScopeTrie};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Identity of an actor interacting with the `pekv` engine.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallerId {
    /// Privileged host/system caller bypassing cross-client restrictions.
    System,
    /// Named client or tenant identifier (e.g., `alice`, `worker_1`).
    Client(String),
}

impl CallerId {
    /// Construct [`CallerId::System`].
    #[must_use]
    pub fn system() -> Self {
        Self::System
    }

    /// Construct [`CallerId::Client`] from a client or tenant identifier.
    #[must_use]
    pub fn client(id: impl Into<String>) -> Self {
        Self::Client(id.into())
    }

    /// Return the identifier string (`"system"` for [`CallerId::System`]).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::System => "system",
            Self::Client(id) => id.as_str(),
        }
    }
}

impl fmt::Display for CallerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System => f.write_str("system"),
            Self::Client(id) => write!(f, "client:{}", id),
        }
    }
}

/// Operation requested against a [`NameScope`] or [`ScopePattern`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ScopeAction {
    /// Read state values or scan keys.
    Read,
    /// Mutate, delete, or publish to a scope.
    Write,
    /// Subscribe to reactive updates on a scope or pattern.
    Watch,
    /// Administrative privilege (granted to [`CallerId::System`] or explicit admin rules).
    Admin,
}

impl ScopeAction {
    /// Return the lowercase wire representation of this action.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Watch => "watch",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for ScopeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Security mode governing cross-client Read/Watch defaults when no explicit ACL rule matches.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SecurityMode {
    /// Cross-client `Read` and `Watch` on non-`sys` scopes are permitted unless explicitly denied.
    #[default]
    Open,
    /// Cross-client `Read` and `Watch` are permitted only under configured public-read prefixes
    /// (default `["shared"]`), keeping client-owned prefixes (such as `ns:<id>:**`) isolated.
    Scoped,
    /// Cross-client `Read`, `Write`, and `Watch` are denied unless explicitly allowed.
    Strict,
}

impl SecurityMode {
    /// Return the lowercase string name (`"open"`, `"scoped"`, or `"strict"`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Scoped => "scoped",
            Self::Strict => "strict",
        }
    }

    /// Return `true` when operating in [`SecurityMode::Open`].
    #[must_use]
    pub fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }

    /// Return `true` when operating in [`SecurityMode::Scoped`].
    #[must_use]
    pub fn is_scoped(self) -> bool {
        matches!(self, Self::Scoped)
    }

    /// Return `true` when operating in [`SecurityMode::Strict`].
    #[must_use]
    pub fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

/// Decision outcome for an [`AclRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleEffect {
    /// Permit matching actions.
    Allow,
    /// Deny matching actions.
    Deny,
}

/// Dynamic prefix/wildcard ACL rule stored in [`AclEngine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AclRule {
    /// Target caller (`None` matches any [`CallerId::Client`]).
    pub caller: Option<CallerId>,
    /// Hierarchical scope pattern covered by this rule.
    pub pattern: ScopePattern,
    /// Actions governed by this rule.
    pub actions: Vec<ScopeAction>,
    /// Allow or Deny decision.
    pub effect: RuleEffect,
    /// Explicit tie-break priority (higher wins).
    pub priority: i32,
}

impl AclRule {
    /// Create an allow rule for the given `caller`, `pattern`, and `actions`.
    #[must_use]
    pub fn allow(
        caller: Option<CallerId>,
        pattern: ScopePattern,
        actions: Vec<ScopeAction>,
    ) -> Self {
        Self {
            caller,
            pattern,
            actions,
            effect: RuleEffect::Allow,
            priority: 0,
        }
    }

    /// Create a deny rule for the given `caller`, `pattern`, and `actions`.
    #[must_use]
    pub fn deny(
        caller: Option<CallerId>,
        pattern: ScopePattern,
        actions: Vec<ScopeAction>,
    ) -> Self {
        Self {
            caller,
            pattern,
            actions,
            effect: RuleEffect::Deny,
            priority: 0,
        }
    }

    /// Override tie-break priority (higher values take precedence).
    #[must_use]
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    fn applies_to_caller(&self, caller: &CallerId) -> bool {
        match &self.caller {
            None => matches!(caller, CallerId::Client(_)),
            Some(c) => c == caller,
        }
    }

    fn specificity_key(&self) -> ((usize, usize, usize), i32, usize, usize) {
        (
            self.pattern.specificity(),
            self.priority,
            usize::from(self.caller.is_some()),
            usize::from(self.effect == RuleEffect::Deny),
        )
    }
}

/// Explanation of which ACL evaluation stage determined an access decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AclDecisionReason {
    /// Caller is [`CallerId::System`], bypassing all ACL restrictions.
    SystemCaller,
    /// Decision matched an explicit [`AclRule`].
    ExplicitRule(AclRule),
    /// Decision granted via implicit `<owner_prefix>:<client_id>` self-ownership.
    SelfOwnership {
        /// Matched owner prefix.
        owner_prefix: String,
    },
    /// Access under `sys:**` was rejected for a non-system caller.
    SystemScopeRestricted,
    /// Access was permitted under [`SecurityMode::Open`] default read/watch policy.
    OpenModeDefault,
    /// Access was permitted under [`SecurityMode::Scoped`] public-read prefix policy.
    ScopedModePublicPrefix {
        /// Matched public-read prefix.
        prefix: String,
    },
    /// No allow policy matched under current [`SecurityMode`].
    DefaultDeny,
}

/// Diagnostic outcome returned by [`AclEngine::explain`] and [`AclEngine::explain_pattern`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AclDecision {
    /// Whether the requested action is permitted.
    pub allowed: bool,
    /// Specific evaluation stage or rule that produced this decision.
    pub reason: AclDecisionReason,
}

/// Serializable snapshot of [`AclEngine`] configuration and dynamic rule table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AclSnapshot {
    /// Active [`SecurityMode`].
    pub security_mode: SecurityMode,
    /// Configured owner prefixes granting implicit self-ownership.
    pub owner_prefixes: Vec<String>,
    /// Configured prefixes readable/watchable across clients in [`SecurityMode::Scoped`].
    pub public_read_prefixes: Vec<String>,
    /// Registered dynamic ACL rules.
    pub rules: Vec<AclRule>,
}

struct AclState {
    security_mode: SecurityMode,
    owner_prefixes: Vec<String>,
    public_read_prefixes: Vec<String>,
    trie: ScopeTrie<AclRule>,
    rules: Vec<AclRule>,
}

/// Thread-safe hierarchical ACL engine evaluating whitelist/blacklist rules and [`SecurityMode`].
pub struct AclEngine {
    inner: RwLock<AclState>,
}

impl std::fmt::Debug for AclEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.read();
        f.debug_struct("AclEngine")
            .field("security_mode", &guard.security_mode)
            .field("rule_count", &guard.rules.len())
            .finish()
    }
}

impl Default for AclEngine {
    fn default() -> Self {
        Self::new(SecurityMode::Open)
    }
}

impl AclEngine {
    /// Construct a new [`AclEngine`] configured with `security_mode`, default
    /// owner prefixes `["ns", "shared"]`, and default public-read prefixes `["shared"]`.
    #[must_use]
    pub fn new(security_mode: SecurityMode) -> Self {
        Self {
            inner: RwLock::new(AclState {
                security_mode,
                owner_prefixes: vec!["ns".to_string(), "shared".to_string()],
                public_read_prefixes: vec!["shared".to_string()],
                trie: ScopeTrie::new(),
                rules: Vec::new(),
            }),
        }
    }

    /// Return the currently configured owner prefixes granting implicit self-ownership
    /// on `<prefix>:<client_id>:**` scopes.
    #[must_use]
    pub fn owner_prefixes(&self) -> Vec<String> {
        self.inner.read().owner_prefixes.clone()
    }

    /// Replace the top-level owner prefixes whose second segment grants implicit self-ownership
    /// to matching [`CallerId::Client`] callers.
    pub fn set_owner_prefixes<I, S>(&self, prefixes: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.inner.write().owner_prefixes = prefixes.into_iter().map(Into::into).collect();
    }

    /// Return the prefixes permitted for cross-client `Read` and `Watch` in [`SecurityMode::Scoped`].
    #[must_use]
    pub fn public_read_prefixes(&self) -> Vec<String> {
        self.inner.read().public_read_prefixes.clone()
    }

    /// Replace the top-level prefixes readable and watchable across clients in [`SecurityMode::Scoped`].
    pub fn set_public_read_prefixes<I, S>(&self, prefixes: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.inner.write().public_read_prefixes = prefixes.into_iter().map(Into::into).collect();
    }

    /// Return the currently active [`SecurityMode`].
    #[must_use]
    pub fn security_mode(&self) -> SecurityMode {
        self.inner.read().security_mode
    }

    /// Update the active [`SecurityMode`].
    pub fn set_security_mode(&self, mode: SecurityMode) {
        self.inner.write().security_mode = mode;
    }

    /// Export the complete ACL mode, prefixes, and dynamic rule set as a serializable snapshot.
    #[must_use]
    pub fn export_snapshot(&self) -> AclSnapshot {
        let guard = self.inner.read();
        AclSnapshot {
            security_mode: guard.security_mode,
            owner_prefixes: guard.owner_prefixes.clone(),
            public_read_prefixes: guard.public_read_prefixes.clone(),
            rules: guard.rules.clone(),
        }
    }

    /// Replace active ACL configuration and rebuild the rule trie from an [`AclSnapshot`].
    pub fn restore_snapshot(&self, snapshot: AclSnapshot) {
        let mut guard = self.inner.write();
        guard.security_mode = snapshot.security_mode;
        guard.owner_prefixes = snapshot.owner_prefixes;
        guard.public_read_prefixes = snapshot.public_read_prefixes;
        guard.rules.clear();
        guard.trie.clear();
        for rule in snapshot.rules {
            guard.trie.insert(&rule.pattern, rule.clone());
            guard.rules.push(rule);
        }
    }

    /// Insert or replace rules sharing the same `(caller, pattern)` key.
    pub fn upsert_rule(&self, rule: AclRule) {
        let mut guard = self.inner.write();
        guard
            .rules
            .retain(|r| !(r.caller == rule.caller && r.pattern == rule.pattern));
        guard
            .trie
            .retain(|r| !(r.caller == rule.caller && r.pattern == rule.pattern));
        guard.trie.insert(&rule.pattern, rule.clone());
        guard.rules.push(rule);
    }

    /// Add a rule while preserving rules with different [`RuleEffect`] on the same `(caller, pattern)`.
    pub fn add_rule(&self, rule: AclRule) {
        let mut guard = self.inner.write();
        guard.rules.retain(|r| {
            !(r.caller == rule.caller && r.pattern == rule.pattern && r.effect == rule.effect)
        });
        guard.trie.retain(|r| {
            !(r.caller == rule.caller && r.pattern == rule.pattern && r.effect == rule.effect)
        });
        guard.trie.insert(&rule.pattern, rule.clone());
        guard.rules.push(rule);
    }

    /// Remove rules matching `(caller, pattern)`.
    pub fn remove_rules(&self, caller: Option<&CallerId>, pattern: &ScopePattern) {
        let target_caller = caller.cloned();
        let mut guard = self.inner.write();
        guard
            .rules
            .retain(|r| !(r.caller == target_caller && &r.pattern == pattern));
        guard
            .trie
            .retain(|r| !(r.caller == target_caller && &r.pattern == pattern));
    }

    /// Remove all explicit rules matching a predicate.
    pub fn retain_rules<F>(&self, mut predicate: F)
    where
        F: FnMut(&AclRule) -> bool,
    {
        let mut guard = self.inner.write();
        guard.rules.retain(|r| predicate(r));
        guard.trie.clear();
        let cloned = guard.rules.clone();
        for rule in cloned {
            let pat = rule.pattern.clone();
            guard.trie.insert(&pat, rule);
        }
    }

    /// Remove all explicit rules from the engine.
    pub fn clear_rules(&self) {
        let mut guard = self.inner.write();
        guard.rules.clear();
        guard.trie.clear();
    }

    /// Return a snapshot of all currently registered explicit [`AclRule`] entries.
    #[must_use]
    pub fn list_rules(&self) -> Vec<AclRule> {
        self.inner.read().rules.clone()
    }

    /// Explain the ACL evaluation decision on a concrete [`NameScope`].
    #[must_use]
    pub fn explain(
        &self,
        caller: &CallerId,
        scope: &NameScope,
        action: ScopeAction,
    ) -> AclDecision {
        let client_id = match caller {
            CallerId::System => {
                return AclDecision {
                    allowed: true,
                    reason: AclDecisionReason::SystemCaller,
                };
            }
            CallerId::Client(id) => id.as_str(),
        };

        let guard = self.inner.read();
        let candidates = guard.trie.find_matches(scope);
        let best = candidates
            .into_iter()
            .filter(|r| r.applies_to_caller(caller) && r.actions.contains(&action))
            .max_by_key(|r| r.specificity_key())
            .cloned();

        if let Some(rule) = best {
            return AclDecision {
                allowed: rule.effect == RuleEffect::Allow,
                reason: AclDecisionReason::ExplicitRule(rule),
            };
        }

        // Self-ownership under `<prefix>:<client_id>:**` for configured owner prefixes
        // for Read/Write/Watch (not Admin).
        if action != ScopeAction::Admin
            && let Some(owner_prefix) = guard
                .owner_prefixes
                .iter()
                .find(|prefix| scope.starts_with_segments(&[prefix.as_str(), client_id]))
        {
            return AclDecision {
                allowed: true,
                reason: AclDecisionReason::SelfOwnership {
                    owner_prefix: owner_prefix.clone(),
                },
            };
        }

        // System scopes (`sys:**`) are always denied to clients unless explicitly allowed above.
        if scope.starts_with_segments(&["sys"]) {
            return AclDecision {
                allowed: false,
                reason: AclDecisionReason::SystemScopeRestricted,
            };
        }

        if matches!(action, ScopeAction::Read | ScopeAction::Watch) {
            if guard.security_mode.is_open() {
                return AclDecision {
                    allowed: true,
                    reason: AclDecisionReason::OpenModeDefault,
                };
            }
            if guard.security_mode.is_scoped()
                && let Some(first) = scope.segments().first()
                && guard.public_read_prefixes.iter().any(|p| p == first)
            {
                return AclDecision {
                    allowed: true,
                    reason: AclDecisionReason::ScopedModePublicPrefix {
                        prefix: first.clone(),
                    },
                };
            }
        }

        AclDecision {
            allowed: false,
            reason: AclDecisionReason::DefaultDeny,
        }
    }

    /// Explain the ACL evaluation decision on a [`ScopePattern`].
    #[must_use]
    pub fn explain_pattern(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
        action: ScopeAction,
    ) -> AclDecision {
        let client_id = match caller {
            CallerId::System => {
                return AclDecision {
                    allowed: true,
                    reason: AclDecisionReason::SystemCaller,
                };
            }
            CallerId::Client(id) => id.as_str(),
        };

        let guard = self.inner.read();
        let covering = guard
            .rules
            .iter()
            .filter(|r| {
                r.applies_to_caller(caller)
                    && r.actions.contains(&action)
                    && r.pattern.subsumes(pattern)
            })
            .max_by_key(|r| r.specificity_key())
            .cloned();

        if let Some(rule) = covering {
            return AclDecision {
                allowed: rule.effect == RuleEffect::Allow,
                reason: AclDecisionReason::ExplicitRule(rule),
            };
        }

        let segs = pattern.segments();
        if action != ScopeAction::Admin
            && segs.len() >= 2
            && let PatternSegment::Exact(prefix) = &segs[0]
            && guard.owner_prefixes.iter().any(|p| p == prefix)
            && segs[1] == PatternSegment::Exact(client_id.to_string())
        {
            return AclDecision {
                allowed: true,
                reason: AclDecisionReason::SelfOwnership {
                    owner_prefix: prefix.clone(),
                },
            };
        }

        if matches!(segs.first(), Some(PatternSegment::Exact(s)) if s == "sys") {
            return AclDecision {
                allowed: false,
                reason: AclDecisionReason::SystemScopeRestricted,
            };
        }

        if matches!(action, ScopeAction::Read | ScopeAction::Watch)
            && let Some(PatternSegment::Exact(first)) = segs.first()
        {
            if guard.security_mode.is_open() {
                return AclDecision {
                    allowed: true,
                    reason: AclDecisionReason::OpenModeDefault,
                };
            }
            if guard.security_mode.is_scoped()
                && guard.public_read_prefixes.iter().any(|p| p == first)
            {
                return AclDecision {
                    allowed: true,
                    reason: AclDecisionReason::ScopedModePublicPrefix {
                        prefix: first.clone(),
                    },
                };
            }
        }

        AclDecision {
            allowed: false,
            reason: AclDecisionReason::DefaultDeny,
        }
    }

    /// Enforce ACL on a concrete [`NameScope`].
    pub fn check_access(
        &self,
        caller: &CallerId,
        scope: &NameScope,
        action: ScopeAction,
    ) -> Result<(), PekvError> {
        if self.explain(caller, scope, action).allowed {
            Ok(())
        } else {
            Err(PekvError::AccessDenied {
                caller: caller.to_string(),
                action: action.to_string(),
                scope: scope.to_string(),
            })
        }
    }

    /// Enforce entry ACL for pattern-level operations (such as `watch` or `delete_matching`).
    pub fn check_pattern_access(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
        action: ScopeAction,
    ) -> Result<(), PekvError> {
        if self.explain_pattern(caller, pattern, action).allowed {
            Ok(())
        } else {
            Err(PekvError::AccessDenied {
                caller: caller.to_string(),
                action: action.to_string(),
                scope: pattern.to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_and_strict_mode_acl_precedence() {
        let sys = CallerId::system();
        let alice = CallerId::client("alice");
        let bob = CallerId::client("bob");

        let sys_scope = NameScope::parse("sys:room:status").unwrap();
        let alice_db = NameScope::parse("ns:alice:db:scores:u1").unwrap();
        let alice_cfg = NameScope::parse("ns:alice:db:config:timeout").unwrap();
        let shared_topic = NameScope::parse("shared:alice:round").unwrap();

        let acl = AclEngine::new(SecurityMode::Open);

        // System bypasses all checks
        assert!(
            acl.check_access(&sys, &sys_scope, ScopeAction::Admin)
                .is_ok()
        );
        assert!(
            acl.check_access(&sys, &alice_db, ScopeAction::Write)
                .is_ok()
        );

        // Self ownership allows Read/Write/Watch, denies Admin
        assert!(
            acl.check_access(&alice, &alice_db, ScopeAction::Write)
                .is_ok()
        );
        assert!(
            acl.check_access(&alice, &alice_db, ScopeAction::Admin)
                .is_err()
        );

        // Open mode: cross-client Read/Watch allowed on ns/shared, Write denied, sys denied
        assert!(acl.check_access(&bob, &alice_db, ScopeAction::Read).is_ok());
        assert!(
            acl.check_access(&bob, &alice_db, ScopeAction::Watch)
                .is_ok()
        );
        assert!(
            acl.check_access(&bob, &shared_topic, ScopeAction::Watch)
                .is_ok()
        );
        assert!(
            acl.check_access(&bob, &alice_db, ScopeAction::Write)
                .is_err()
        );
        assert!(
            acl.check_access(&bob, &sys_scope, ScopeAction::Read)
                .is_err()
        );

        // Explicit blacklist overrides Open mode auto-allow
        acl.upsert_rule(AclRule::deny(
            Some(bob.clone()),
            ScopePattern::parse("ns:alice:db:scores:*").unwrap(),
            vec![ScopeAction::Read, ScopeAction::Watch],
        ));
        assert!(
            acl.check_access(&bob, &alice_db, ScopeAction::Read)
                .is_err()
        );
        assert!(
            acl.check_access(&bob, &alice_db, ScopeAction::Watch)
                .is_err()
        );

        // Switch to Strict mode: ungranted cross-client Read/Watch immediately denied
        acl.set_security_mode(SecurityMode::Strict);
        assert!(
            acl.check_access(&bob, &alice_cfg, ScopeAction::Read)
                .is_err()
        );
        assert!(
            acl.check_access(&bob, &shared_topic, ScopeAction::Watch)
                .is_err()
        );

        // Custom owner prefixes allow hosts to configure domain-specific self-ownership
        let tenant_scope = NameScope::parse("tenant:alice:db:kv:k1").unwrap();
        assert!(
            acl.check_access(&alice, &tenant_scope, ScopeAction::Write)
                .is_err()
        );
        acl.set_owner_prefixes(["tenant", "shared"]);
        assert_eq!(acl.owner_prefixes(), vec!["tenant", "shared"]);
        assert!(
            acl.check_access(&alice, &tenant_scope, ScopeAction::Write)
                .is_ok()
        );
        acl.set_owner_prefixes(["ns", "shared"]);

        // Wildcard Allow + Narrower Deny: narrower Deny wins on config, Allow wins on others
        acl.upsert_rule(AclRule::allow(
            Some(bob.clone()),
            ScopePattern::parse("ns:alice:db:**").unwrap(),
            vec![ScopeAction::Read, ScopeAction::Write, ScopeAction::Watch],
        ));
        acl.upsert_rule(AclRule::deny(
            Some(bob.clone()),
            ScopePattern::parse("ns:alice:db:config:*").unwrap(),
            vec![ScopeAction::Write],
        ));
        assert!(
            acl.check_access(&bob, &alice_cfg, ScopeAction::Read)
                .is_ok()
        );
        assert!(
            acl.check_access(&bob, &alice_cfg, ScopeAction::Write)
                .is_err()
        );

        // Pattern entry check rejects broad `**` in strict mode, accepts authorized narrow pattern
        assert!(
            acl.check_pattern_access(
                &bob,
                &ScopePattern::parse("ns:**").unwrap(),
                ScopeAction::Watch
            )
            .is_err()
        );
        assert!(
            acl.check_pattern_access(
                &bob,
                &ScopePattern::parse("ns:alice:db:config:*").unwrap(),
                ScopeAction::Watch
            )
            .is_ok()
        );
    }

    #[test]
    fn test_scoped_mode_explain_and_snapshot_roundtrip() {
        let sys = CallerId::system();
        let alice = CallerId::client("alice");
        let bob = CallerId::client("bob");

        let acl = AclEngine::new(SecurityMode::Scoped);
        acl.set_owner_prefixes(["tenant", "shared"]);
        acl.set_public_read_prefixes(["shared", "catalog"]);

        let tenant_alice = NameScope::parse("tenant:alice:db:k1").unwrap();
        let shared_alice = NameScope::parse("shared:alice:events").unwrap();
        let catalog_item = NameScope::parse("catalog:prices:btc").unwrap();
        let sys_cfg = NameScope::parse("sys:persist:cfg").unwrap();

        // System bypasses everything
        assert_eq!(
            acl.explain(&sys, &sys_cfg, ScopeAction::Admin),
            AclDecision {
                allowed: true,
                reason: AclDecisionReason::SystemCaller,
            }
        );

        // Self-ownership works on tenant prefix
        assert_eq!(
            acl.explain(&alice, &tenant_alice, ScopeAction::Write),
            AclDecision {
                allowed: true,
                reason: AclDecisionReason::SelfOwnership {
                    owner_prefix: "tenant".to_string(),
                },
            }
        );

        // Scoped mode isolates cross-client `tenant:**`, permits `shared` and `catalog` Read/Watch
        assert_eq!(
            acl.explain(&bob, &tenant_alice, ScopeAction::Read),
            AclDecision {
                allowed: false,
                reason: AclDecisionReason::DefaultDeny,
            }
        );
        assert_eq!(
            acl.explain(&bob, &shared_alice, ScopeAction::Read),
            AclDecision {
                allowed: true,
                reason: AclDecisionReason::ScopedModePublicPrefix {
                    prefix: "shared".to_string(),
                },
            }
        );
        assert_eq!(
            acl.explain(&bob, &catalog_item, ScopeAction::Watch),
            AclDecision {
                allowed: true,
                reason: AclDecisionReason::ScopedModePublicPrefix {
                    prefix: "catalog".to_string(),
                },
            }
        );
        // Cross-client Write under public_read_prefixes stays denied
        assert!(!acl.explain(&bob, &shared_alice, ScopeAction::Write).allowed);
        // `sys` remains restricted
        assert_eq!(
            acl.explain(&bob, &sys_cfg, ScopeAction::Read),
            AclDecision {
                allowed: false,
                reason: AclDecisionReason::SystemScopeRestricted,
            }
        );

        // Pattern check in Scoped mode permits `shared:*` Watch, denies `tenant:*` Watch
        assert!(
            acl.explain_pattern(
                &bob,
                &ScopePattern::parse("shared:alice:*").unwrap(),
                ScopeAction::Watch
            )
            .allowed
        );
        assert!(
            !acl.explain_pattern(
                &bob,
                &ScopePattern::parse("tenant:alice:*").unwrap(),
                ScopeAction::Watch
            )
            .allowed
        );

        // Explicit rule overrides Scoped default and appears in explain()
        let deny_rule = AclRule::deny(
            Some(bob.clone()),
            ScopePattern::parse("shared:alice:events").unwrap(),
            vec![ScopeAction::Read],
        );
        acl.upsert_rule(deny_rule.clone());
        assert_eq!(
            acl.explain(&bob, &shared_alice, ScopeAction::Read),
            AclDecision {
                allowed: false,
                reason: AclDecisionReason::ExplicitRule(deny_rule),
            }
        );

        // Export + JSON serialize + restore onto a fresh AclEngine
        let json_str = serde_json::to_string(&acl.export_snapshot()).unwrap();
        let decoded: AclSnapshot = serde_json::from_str(&json_str).unwrap();

        let restored = AclEngine::new(SecurityMode::Strict);
        restored.restore_snapshot(decoded);
        assert_eq!(restored.security_mode(), SecurityMode::Scoped);
        assert_eq!(restored.owner_prefixes(), vec!["tenant", "shared"]);
        assert_eq!(restored.public_read_prefixes(), vec!["shared", "catalog"]);
        assert!(
            restored
                .check_access(&alice, &tenant_alice, ScopeAction::Write)
                .is_ok()
        );
        assert!(
            restored
                .check_access(&bob, &catalog_item, ScopeAction::Read)
                .is_ok()
        );
        assert!(
            restored
                .check_access(&bob, &shared_alice, ScopeAction::Read)
                .is_err()
        );
    }
}
