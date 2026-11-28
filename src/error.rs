use thiserror::Error;

/// Unified error type returned by `pekv` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PekvError {
    /// Concrete scope path failed syntax or traversal validation.
    #[error("invalid name scope '{raw}': {reason}")]
    InvalidScope {
        /// Raw input string that failed validation.
        raw: String,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Scope wildcard pattern failed syntax or traversal validation.
    #[error("invalid scope pattern '{raw}': {reason}")]
    InvalidPattern {
        /// Raw pattern string that failed validation.
        raw: String,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Caller lacked permission for the requested action on the target scope.
    #[error("access denied for caller '{caller}' performing '{action}' on '{scope}'")]
    AccessDenied {
        /// Caller identity attempting the operation.
        caller: String,
        /// Action attempted (`read`, `write`, `watch`, or `admin`).
        action: String,
        /// Target scope or pattern.
        scope: String,
    },

    /// Optimistic CAS write observed a different `mod_revision` than expected.
    #[error("CAS conflict on '{scope}': expected mod_revision {expected}, actual {actual}")]
    CasConflict {
        /// Target scope that suffered the CAS mismatch.
        scope: String,
        /// Revision expected by the caller (`0` indicates key absence).
        expected: u64,
        /// Actual current `mod_revision` (`0` if absent).
        actual: u64,
    },

    /// Ephemeral lease write attempted on a persistent scope or persistent key.
    #[error("lease conflict on '{scope}': {reason}")]
    LeaseConflict {
        /// Target scope that cannot be bound to an ephemeral lease.
        scope: String,
        /// Reason why lease binding was rejected.
        reason: String,
    },

    /// Configured storage key count or payload byte limit was exceeded.
    #[error("{resource} limit exceeded: limit {limit}, actual {actual}")]
    LimitExceeded {
        /// Name of the exceeded resource limit (`"value_bytes"` or `"keys"`).
        resource: String,
        /// Configured upper limit.
        limit: usize,
        /// Observed size or count that exceeded `limit`.
        actual: usize,
    },

    /// Lease identifier does not exist or has already expired.
    #[error("lease {lease_id} not found or expired")]
    LeaseNotFound {
        /// Numeric lease identifier.
        lease_id: u64,
    },

    /// Requested historical watch revision was evicted from the bounded ring buffer.
    #[error(
        "requested revision {requested} has been compacted (earliest available: {earliest_available})"
    )]
    RevisionCompacted {
        /// Starting revision requested by the subscriber.
        requested: u64,
        /// Earliest revision still retained in the watch buffer.
        earliest_available: u64,
    },

    /// Persistent backend I/O or transaction failure.
    #[error("storage backend error: {0}")]
    Backend(String),

    /// JSON or binary payload encoding/decoding failure.
    #[error("serialization error: {0}")]
    Serialization(String),
}
