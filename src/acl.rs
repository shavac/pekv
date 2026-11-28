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
pub enum SecurityMode {
    /// Cross-client `Read` and `Watch` are permitted unless explicitly denied.
    #[default]
    Open,
    /// Cross-client `Read`, `Write`, and `Watch` are denied unless explicitly allowed.
    Strict,
}

impl SecurityMode {
    /// Return the lowercase string name (`"open"` or `"strict"`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Strict => "strict",
        }
    }

    /// Return `true` when operating in [`SecurityMode::Open`].
    #[must_use]
    pub fn is_open(self) -> bool {
        matches!(self, Self::Open)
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

struct AclState {
    security_mode: SecurityMode,
    owner_prefixes: Vec<String>,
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
    /// Construct a new [`AclEngine`] configured with `security_mode` and default
    /// owner prefixes `["ns", "shared"]`.
    #[must_use]
    pub fn new(security_mode: SecurityMode) -> Self {
        Self {
            inner: RwLock::new(AclState {
                security_mode,
                owner_prefixes: vec!["ns".to_string(), "shared".to_string()],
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

    /// Return the currently active [`SecurityMode`].
    #[must_use]
    pub fn security_mode(&self) -> SecurityMode {
        self.inner.read().security_mode
    }

    /// Update the active [`SecurityMode`].
    pub fn set_security_mode(&self, mode: SecurityMode) {
        self.inner.write().security_mode = mode;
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

    /// Enforce ACL on a concrete [`NameScope`].
    pub fn check_access(
        &self,
        caller: &CallerId,
        scope: &NameScope,
        action: ScopeAction,
    ) -> Result<(), PekvError> {
        let client_id = match caller {
            CallerId::System => return Ok(()),
            CallerId::Client(id) => id.as_str(),
        };

        let guard = self.inner.read();
        let candidates = guard.trie.find_matches(scope);
        let best = candidates
            .into_iter()
            .filter(|r| r.applies_to_caller(caller) && r.actions.contains(&action))
            .max_by_key(|r| r.specificity_key());

        if let Some(rule) = best {
            return match rule.effect {
                RuleEffect::Allow => Ok(()),
                RuleEffect::Deny => Err(PekvError::AccessDenied {
                    caller: caller.to_string(),
                    action: action.to_string(),
                    scope: scope.to_string(),
                }),
            };
        }

        // Self-ownership under `<prefix>:<client_id>:**` for configured owner prefixes
        // for Read/Write/Watch (not Admin).
        if action != ScopeAction::Admin
            && guard
                .owner_prefixes
                .iter()
                .any(|prefix| scope.starts_with_segments(&[prefix.as_str(), client_id]))
        {
            return Ok(());
        }

        // System scopes (`sys:**`) are always denied to clients unless explicitly allowed above
        if scope.starts_with_segments(&["sys"]) {
            return Err(PekvError::AccessDenied {
                caller: caller.to_string(),
                action: action.to_string(),
                scope: scope.to_string(),
            });
        }

        // Open mode permits cross-client Read/Watch by default when no Deny rule matched;
        // Write and Admin remain closed unless explicitly granted.
        if guard.security_mode.is_open() && matches!(action, ScopeAction::Read | ScopeAction::Watch)
        {
            return Ok(());
        }

        Err(PekvError::AccessDenied {
            caller: caller.to_string(),
            action: action.to_string(),
            scope: scope.to_string(),
        })
    }

    /// Enforce entry ACL for pattern-level operations (such as `watch` or `delete_prefix`).
    pub fn check_pattern_access(
        &self,
        caller: &CallerId,
        pattern: &ScopePattern,
        action: ScopeAction,
    ) -> Result<(), PekvError> {
        let client_id = match caller {
            CallerId::System => return Ok(()),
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
            .max_by_key(|r| r.specificity_key());

        if let Some(rule) = covering {
            return match rule.effect {
                RuleEffect::Allow => Ok(()),
                RuleEffect::Deny => Err(PekvError::AccessDenied {
                    caller: caller.to_string(),
                    action: action.to_string(),
                    scope: pattern.to_string(),
                }),
            };
        }

        // Self-owned pattern `<owner_prefix>:<client_id>:...`
        let segs = pattern.segments();
        let is_self_owned = segs.len() >= 2
            && matches!(
                &segs[0],
                PatternSegment::Exact(prefix) if guard.owner_prefixes.iter().any(|p| p == prefix)
            )
            && segs[1] == PatternSegment::Exact(client_id.to_string());
        if action != ScopeAction::Admin && is_self_owned {
            return Ok(());
        }

        // Reject broad/system patterns targeting `sys` or root `*`/`**` unless explicitly granted
        let targets_non_sys = segs
            .first()
            .is_some_and(|first| matches!(first, PatternSegment::Exact(s) if s != "sys"));
        if guard.security_mode.is_open()
            && targets_non_sys
            && matches!(action, ScopeAction::Read | ScopeAction::Watch)
        {
            return Ok(());
        }

        Err(PekvError::AccessDenied {
            caller: caller.to_string(),
            action: action.to_string(),
            scope: pattern.to_string(),
        })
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
}
