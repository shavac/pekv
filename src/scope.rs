use crate::error::PekvError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

/// Maximum UTF-8 byte length allowed for a [`NameScope`] or [`ScopePattern`].
pub const MAX_SCOPE_BYTES: usize = 512;

/// Encode a single untrusted identifier or key so it can safely appear
/// as one concrete segment inside a colon-delimited [`NameScope`].
///
/// Typical ASCII identifiers (`uid_42`, `scores`, `v1.2`) remain unchanged, while
/// reserved characters (`%`, `:`, `*`, `/`, `\`, `\0`, whitespace, control chars)
/// and dot traversal segments (`"."`, `".."`) are losslessly escaped.
#[must_use]
pub fn encode_segment(raw: &str) -> String {
    if raw == "." {
        return "%2E".to_string();
    }
    if raw == ".." {
        return "%2E%2E".to_string();
    }
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        let ch = *b as char;
        let must_encode = matches!(b, b'%' | b':' | b'*' | b'/' | b'\\' | 0x00..=0x20 | 0x7F);
        if must_encode || ch.is_ascii_control() {
            use fmt::Write;
            let _ = write!(&mut out, "%{:02X}", b);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Decode a segment previously produced by [`encode_segment`].
#[must_use]
pub fn decode_segment(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let val = u8::from_str_radix(hex, 16).ok()?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn validate_common_segment(seg: &str, raw: &str, is_pattern: bool) -> Result<(), PekvError> {
    let make_err = |reason: &str| -> PekvError {
        if is_pattern {
            PekvError::InvalidPattern {
                raw: raw.to_string(),
                reason: reason.to_string(),
            }
        } else {
            PekvError::InvalidScope {
                raw: raw.to_string(),
                reason: reason.to_string(),
            }
        }
    };

    if seg.is_empty() {
        return Err(make_err("empty segment is not allowed"));
    }
    if seg == "." || seg == ".." {
        return Err(make_err(
            "path traversal segments '.' and '..' are forbidden",
        ));
    }
    if seg
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(make_err(
            "segment contains forbidden path separator, whitespace, or control character",
        ));
    }
    if is_pattern {
        if seg.contains('*') && seg != "*" && seg != "**" {
            return Err(make_err(
                "wildcard characters inside a segment are only allowed as '*' or '**'",
            ));
        }
    } else if seg.contains('*') {
        return Err(make_err(
            "wildcards '*' are not allowed in concrete NameScope",
        ));
    }
    Ok(())
}

/// Strongly typed, validated hierarchical scope key delimited by `:`
/// (e.g., `sys:room:status`, `ns:game24:db:scores:uid_42`, `shared:game24:round`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameScope {
    raw: String,
    segments: Vec<String>,
}

impl NameScope {
    /// Parse and validate a concrete hierarchical scope string.
    pub fn parse(raw: &str) -> Result<Self, PekvError> {
        if raw.is_empty() {
            return Err(PekvError::InvalidScope {
                raw: raw.to_string(),
                reason: "scope cannot be empty".to_string(),
            });
        }
        if raw.len() > MAX_SCOPE_BYTES {
            return Err(PekvError::InvalidScope {
                raw: raw.to_string(),
                reason: format!("scope exceeds max length of {} bytes", MAX_SCOPE_BYTES),
            });
        }
        if raw.starts_with(':') || raw.ends_with(':') {
            return Err(PekvError::InvalidScope {
                raw: raw.to_string(),
                reason: "scope cannot start or end with ':'".to_string(),
            });
        }

        let mut segments = Vec::new();
        for seg in raw.split(':') {
            validate_common_segment(seg, raw, false)?;
            segments.push(seg.to_string());
        }

        Ok(Self {
            raw: raw.to_string(),
            segments,
        })
    }

    /// Construct a [`NameScope`] from pre-split validated segments.
    pub fn from_segments<I, S>(segments: I) -> Result<Self, PekvError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let owned: Vec<String> = segments
            .into_iter()
            .map(|s| s.as_ref().to_string())
            .collect();
        let joined = owned.join(":");
        if owned.is_empty() {
            return Err(PekvError::InvalidScope {
                raw: joined,
                reason: "scope must contain at least one segment".to_string(),
            });
        }
        if joined.len() > MAX_SCOPE_BYTES {
            return Err(PekvError::InvalidScope {
                raw: joined,
                reason: format!("scope exceeds max length of {} bytes", MAX_SCOPE_BYTES),
            });
        }
        for seg in &owned {
            validate_common_segment(seg, &joined, false)?;
        }
        Ok(Self {
            raw: joined,
            segments: owned,
        })
    }

    /// Return the canonical colon-delimited string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Return the validated path segments.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Return `true` if this scope starts with all segments in `prefix`.
    #[must_use]
    pub fn starts_with_segments(&self, prefix: &[&str]) -> bool {
        self.segments.len() >= prefix.len()
            && self.segments.iter().zip(prefix.iter()).all(|(a, b)| a == b)
    }

    /// Convert this concrete scope into an exact [`ScopePattern`].
    #[must_use]
    pub fn to_exact_pattern(&self) -> ScopePattern {
        ScopePattern {
            raw: self.raw.clone(),
            segments: self
                .segments
                .iter()
                .cloned()
                .map(PatternSegment::Exact)
                .collect(),
        }
    }

    /// Extend this scope with a single validated child segment.
    pub fn child(&self, segment: &str) -> Result<Self, PekvError> {
        let mut joined = String::with_capacity(self.raw.len() + 1 + segment.len());
        joined.push_str(&self.raw);
        joined.push(':');
        joined.push_str(segment);
        if joined.len() > MAX_SCOPE_BYTES {
            return Err(PekvError::InvalidScope {
                raw: joined,
                reason: format!("scope exceeds max length of {} bytes", MAX_SCOPE_BYTES),
            });
        }
        validate_common_segment(segment, &joined, false)?;
        let mut segments = self.segments.clone();
        segments.push(segment.to_string());
        Ok(Self {
            raw: joined,
            segments,
        })
    }

    /// Percent-encode `raw` with [`encode_segment`] and append it as a child segment.
    pub fn child_encoded(&self, raw: &str) -> Result<Self, PekvError> {
        let encoded = encode_segment(raw);
        self.child(&encoded)
    }

    /// Convert this concrete scope into a subtree wildcard [`ScopePattern`] (`<scope>:**`).
    #[must_use]
    pub fn to_subtree_pattern(&self) -> ScopePattern {
        let mut segments: Vec<PatternSegment> = self
            .segments
            .iter()
            .cloned()
            .map(PatternSegment::Exact)
            .collect();
        segments.push(PatternSegment::MultiWildcard);
        ScopePattern {
            raw: format!("{}:{}", self.raw, "**"),
            segments,
        }
    }
}

impl AsRef<str> for NameScope {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for NameScope {
    type Err = PekvError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for NameScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for NameScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for NameScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Segment of a [`ScopePattern`], supporting exact text, single-level `*`, and multi-level `**`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PatternSegment {
    /// Literal segment match.
    Exact(String),
    /// Single-segment wildcard (`*`).
    SingleWildcard,
    /// Zero-or-more-segment wildcard (`**`).
    MultiWildcard,
}

/// Hierarchical scope matcher supporting `*` (single segment) and `**` (zero or more segments).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScopePattern {
    raw: String,
    segments: Vec<PatternSegment>,
}

impl ScopePattern {
    /// Parse and validate a colon-delimited scope pattern.
    pub fn parse(raw: &str) -> Result<Self, PekvError> {
        if raw.is_empty() {
            return Err(PekvError::InvalidPattern {
                raw: raw.to_string(),
                reason: "pattern cannot be empty".to_string(),
            });
        }
        if raw.len() > MAX_SCOPE_BYTES {
            return Err(PekvError::InvalidPattern {
                raw: raw.to_string(),
                reason: format!("pattern exceeds max length of {} bytes", MAX_SCOPE_BYTES),
            });
        }
        if raw.starts_with(':') || raw.ends_with(':') {
            return Err(PekvError::InvalidPattern {
                raw: raw.to_string(),
                reason: "pattern cannot start or end with ':'".to_string(),
            });
        }

        let mut segments = Vec::new();
        for seg in raw.split(':') {
            validate_common_segment(seg, raw, true)?;
            match seg {
                "*" => segments.push(PatternSegment::SingleWildcard),
                "**" => segments.push(PatternSegment::MultiWildcard),
                exact => segments.push(PatternSegment::Exact(exact.to_string())),
            }
        }

        Ok(Self {
            raw: raw.to_string(),
            segments,
        })
    }

    /// Return the canonical colon-delimited pattern string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Return the parsed pattern segments.
    #[must_use]
    pub fn segments(&self) -> &[PatternSegment] {
        &self.segments
    }

    /// Returns `true` if `scope` matches this pattern.
    #[must_use]
    pub fn matches(&self, scope: &NameScope) -> bool {
        match_pattern_vs_scope(&self.segments, scope.segments())
    }

    /// Returns `true` if every concrete scope matching `other` also matches `self`.
    #[must_use]
    pub fn subsumes(&self, other: &ScopePattern) -> bool {
        pattern_subsumes(&self.segments, &other.segments)
    }

    /// Specificity tuple used to order competing rules:
    /// `(exact_segment_count, has_no_multi_wildcard, single_wildcard_count)`.
    #[must_use]
    pub fn specificity(&self) -> (usize, usize, usize) {
        let mut exact = 0usize;
        let mut single = 0usize;
        let mut has_multi = false;
        for seg in &self.segments {
            match seg {
                PatternSegment::Exact(_) => exact += 1,
                PatternSegment::SingleWildcard => single += 1,
                PatternSegment::MultiWildcard => has_multi = true,
            }
        }
        (exact, usize::from(!has_multi), single)
    }
}

impl AsRef<str> for ScopePattern {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for ScopePattern {
    type Err = PekvError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for ScopePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for ScopePattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for ScopePattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn match_pattern_vs_scope(pat: &[PatternSegment], scope: &[String]) -> bool {
    let m = pat.len();
    let n = scope.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;

    for i in (0..m).rev() {
        if pat[i] == PatternSegment::MultiWildcard {
            dp[i][n] = dp[i + 1][n];
        }
        for j in (0..n).rev() {
            dp[i][j] = match &pat[i] {
                PatternSegment::Exact(expected) => expected == &scope[j] && dp[i + 1][j + 1],
                PatternSegment::SingleWildcard => dp[i + 1][j + 1],
                PatternSegment::MultiWildcard => dp[i + 1][j] || dp[i][j + 1],
            };
        }
    }

    dp[0][0]
}

fn pattern_subsumes(broad: &[PatternSegment], narrow: &[PatternSegment]) -> bool {
    let m = broad.len();
    let n = narrow.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;

    for i in (0..m).rev() {
        if broad[i] == PatternSegment::MultiWildcard {
            dp[i][n] = dp[i + 1][n];
        }
        for j in (0..n).rev() {
            dp[i][j] = match &broad[i] {
                PatternSegment::MultiWildcard => dp[i + 1][j] || dp[i][j + 1],
                PatternSegment::SingleWildcard => match &narrow[j] {
                    PatternSegment::Exact(_) | PatternSegment::SingleWildcard => dp[i + 1][j + 1],
                    PatternSegment::MultiWildcard => false,
                },
                PatternSegment::Exact(b_seg) => match &narrow[j] {
                    PatternSegment::Exact(n_seg) => b_seg == n_seg && dp[i + 1][j + 1],
                    _ => false,
                },
            };
        }
    }

    dp[0][0]
}

#[derive(Debug, Clone)]
struct TrieNode<T> {
    exact_children: HashMap<String, TrieNode<T>>,
    single_wildcard: Option<Box<TrieNode<T>>>,
    multi_wildcard: Option<Box<TrieNode<T>>>,
    entries: Vec<(u64, T)>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            exact_children: HashMap::new(),
            single_wildcard: None,
            multi_wildcard: None,
            entries: Vec::new(),
        }
    }
}

impl<T> TrieNode<T> {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.exact_children.is_empty()
            && self.single_wildcard.is_none()
            && self.multi_wildcard.is_none()
    }

    fn insert(&mut self, id: u64, rest: &[PatternSegment], value: T) {
        let Some((first, tail)) = rest.split_first() else {
            self.entries.push((id, value));
            return;
        };
        match first {
            PatternSegment::Exact(s) => {
                self.exact_children
                    .entry(s.clone())
                    .or_default()
                    .insert(id, tail, value);
            }
            PatternSegment::SingleWildcard => {
                self.single_wildcard
                    .get_or_insert_with(|| Box::new(TrieNode::default()))
                    .insert(id, tail, value);
            }
            PatternSegment::MultiWildcard => {
                self.multi_wildcard
                    .get_or_insert_with(|| Box::new(TrieNode::default()))
                    .insert(id, tail, value);
            }
        }
    }

    fn retain<F>(&mut self, predicate: &mut F)
    where
        F: FnMut(&T) -> bool,
    {
        self.entries.retain(|(_, v)| predicate(v));
        self.exact_children.retain(|_, child| {
            child.retain(predicate);
            !child.is_empty()
        });
        if let Some(ref mut child) = self.single_wildcard {
            child.retain(predicate);
            if child.is_empty() {
                self.single_wildcard = None;
            }
        }
        if let Some(ref mut child) = self.multi_wildcard {
            child.retain(predicate);
            if child.is_empty() {
                self.multi_wildcard = None;
            }
        }
    }

    fn collect_matches<'a>(
        &'a self,
        segments: &[String],
        seen_ids: &mut HashSet<u64>,
        out: &mut Vec<&'a T>,
    ) {
        if segments.is_empty() {
            for (id, val) in &self.entries {
                if seen_ids.insert(*id) {
                    out.push(val);
                }
            }
            if let Some(ref multi) = self.multi_wildcard {
                multi.collect_matches(&[], seen_ids, out);
            }
            return;
        }

        if let Some(child) = self.exact_children.get(&segments[0]) {
            child.collect_matches(&segments[1..], seen_ids, out);
        }
        if let Some(ref single) = self.single_wildcard {
            single.collect_matches(&segments[1..], seen_ids, out);
        }
        if let Some(ref multi) = self.multi_wildcard {
            for skip in 0..=segments.len() {
                multi.collect_matches(&segments[skip..], seen_ids, out);
            }
        }
    }
}

/// Hierarchical prefix/wildcard trie storing values indexed by [`ScopePattern`].
#[derive(Debug, Clone)]
pub struct ScopeTrie<T> {
    root: TrieNode<T>,
    next_id: u64,
}

impl<T> Default for ScopeTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ScopeTrie<T> {
    /// Construct an empty [`ScopeTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: TrieNode::default(),
            next_id: 1,
        }
    }

    /// Insert a `value` indexed by `pattern`.
    pub fn insert(&mut self, pattern: &ScopePattern, value: T) {
        let id = self.next_id;
        self.next_id += 1;
        self.root.insert(id, pattern.segments(), value);
    }

    /// Retain only entries matching `predicate`, pruning empty trie branches.
    pub fn retain<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&T) -> bool,
    {
        self.root.retain(&mut predicate);
    }

    /// Remove all entries from the trie.
    pub fn clear(&mut self) {
        self.root = TrieNode::default();
    }

    /// Find all stored entries whose pattern matches `scope`.
    #[must_use]
    pub fn find_matches<'a>(&'a self, scope: &NameScope) -> Vec<&'a T> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        self.root
            .collect_matches(scope.segments(), &mut seen, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_name_scope_validation_and_segment_encoding() {
        assert!(NameScope::parse("sys:room:status").is_ok());
        assert!(NameScope::parse("ns:game24:db:scores:uid_42").is_ok());
        assert!(NameScope::parse("shared:topic:round").is_ok());

        // Reject empty, leading/trailing colons, double colons, traversal, wildcards, slashes
        assert!(NameScope::parse("").is_err());
        assert!(NameScope::parse(":sys").is_err());
        assert!(NameScope::parse("sys:").is_err());
        assert!(NameScope::parse("sys::room").is_err());
        assert!(NameScope::parse("ns:.:key").is_err());
        assert!(NameScope::parse("ns:..:key").is_err());
        assert!(NameScope::parse("ns:a/b:key").is_err());
        assert!(NameScope::parse("ns:a\\b:key").is_err());
        assert!(NameScope::parse("ns:a\0b:key").is_err());
        assert!(NameScope::parse("ns:*:key").is_err());

        // Lossless encoding of tricky user keys
        assert_eq!(encode_segment("v1.0"), "v1.0");
        assert_eq!(encode_segment("user.name"), "user.name");
        assert_eq!(encode_segment("."), "%2E");
        assert_eq!(encode_segment(".."), "%2E%2E");
        for raw_key in [
            "uid:123",
            "..",
            ".",
            "a/b",
            "hello world",
            "100%*foo",
            "v1.0",
            "user.name",
        ] {
            let enc = encode_segment(raw_key);
            let scope = NameScope::from_segments(["ns", "game24", "db", "scores", &enc]).unwrap();
            assert_eq!(
                decode_segment(&scope.segments()[4]).as_deref(),
                Some(raw_key)
            );
        }

        // Ergonomic child and subtree builders
        let root = NameScope::parse("ns:game24:db").unwrap();
        let scores = root.child("scores").unwrap();
        let entry = scores.child_encoded("user:42").unwrap();
        assert_eq!(entry.as_str(), "ns:game24:db:scores:user%3A42");
        assert!(root.child("bad/seg").is_err());
        let subtree = scores.to_subtree_pattern();
        assert_eq!(subtree.as_str(), "ns:game24:db:scores:**");
        assert!(subtree.matches(&scores));
        assert!(subtree.matches(&entry));
        assert!(!subtree.matches(&NameScope::parse("ns:game24:db:other:x").unwrap()));
    }

    #[test]
    fn test_scope_pattern_wildcards_and_trie_lookup() {
        let s1 = NameScope::parse("ns:game24:db:scores:u1").unwrap();
        let s2 = NameScope::parse("ns:game24:db:config:timeout").unwrap();
        let s3 = NameScope::parse("shared:game24:round").unwrap();
        let s4 = NameScope::parse("sys:room:status").unwrap();

        let p_single = ScopePattern::parse("ns:game24:db:scores:*").unwrap();
        let p_multi = ScopePattern::parse("ns:game24:db:**").unwrap();
        let p_shared = ScopePattern::parse("shared:*:round").unwrap();
        let p_all_ns = ScopePattern::parse("ns:**").unwrap();

        assert!(p_single.matches(&s1));
        assert!(!p_single.matches(&s2));
        assert!(p_multi.matches(&s1));
        assert!(p_multi.matches(&s2));
        assert!(!p_multi.matches(&s3));
        assert!(p_shared.matches(&s3));
        assert!(p_all_ns.matches(&s1));
        assert!(!p_all_ns.matches(&s4));

        // Subsumption checks
        assert!(p_multi.subsumes(&p_single));
        assert!(!p_single.subsumes(&p_multi));
        assert!(p_all_ns.subsumes(&p_multi));

        // Bad patterns rejected
        assert!(ScopePattern::parse("").is_err());
        assert!(ScopePattern::parse("ns::db").is_err());
        assert!(ScopePattern::parse("ns:foo*:db").is_err());
        assert!(ScopePattern::parse("ns:..:db").is_err());

        // Trie returns all matching values accurately
        let mut trie = ScopeTrie::new();
        trie.insert(&p_single, "scores");
        trie.insert(&p_multi, "db_all");
        trie.insert(&p_shared, "shared_round");

        let mut hits1 = trie.find_matches(&s1);
        hits1.sort();
        assert_eq!(hits1, vec![&"db_all", &"scores"]);

        let hits2 = trie.find_matches(&s2);
        assert_eq!(hits2, vec![&"db_all"]);

        let hits3 = trie.find_matches(&s3);
        assert_eq!(hits3, vec![&"shared_round"]);

        assert!(trie.find_matches(&s4).is_empty());
    }
}
