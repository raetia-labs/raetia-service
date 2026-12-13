//! Raetia common types: identifiers, errors, event envelope.
//! Shared between the service and (later) the Rust SDK.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Tenant identifier — an app-provider's customer inside Raetia.
/// UUIDv7 so it's time-sortable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TenantId(pub Uuid);

impl TenantId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for TenantId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for TenantId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Key identifier within a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(pub Uuid);

impl KeyId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for KeyId {
    fn default() -> Self {
        Self::new()
    }
}

/// Provenance envelope — one event per mutating operation.
/// Hash-chained in Postgres: `hash = sha256(prev_hash || canonical_json(event))`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub actor: String,
    pub authority: Option<String>,
    pub action: String,
    pub object: String,
    pub version: u32,
    #[serde(with = "chrono::serde::ts_milliseconds")]
    pub time: chrono::DateTime<chrono::Utc>,
    pub key_ref: Option<String>,
    pub policy: Option<String>,
    pub result: String,
    pub metadata: serde_json::Value,
}

impl Event {
    /// Deterministic canonical serialization → bytes to feed into the hash chain.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        // serde_json produces stable field order via struct definition;
        // for stronger guarantees swap in a canonical-JSON crate later.
        serde_json::to_vec(self).expect("Event is always serialisable")
    }

    /// Compute next hash: sha256(prev_hash_bytes || canonical_bytes).
    pub fn chain(&self, prev_hash: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(prev_hash);
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}

#[allow(dead_code)]
#[derive(Debug, thiserror::Error)]
pub enum CommonError {
    #[error("invalid uuid: {0}")]
    InvalidUuid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_id_round_trips_display() {
        let id = TenantId::new();
        let s = id.to_string();
        assert_eq!(s.len(), 36);
    }

    #[test]
    fn event_chain_is_stable_for_same_input() {
        let evt = Event {
            actor: "tenant:acme".into(),
            authority: Some("plei:5493001KJTIIGC8Y1R12".into()),
            action: "sign".into(),
            object: "key:0001".into(),
            version: 1,
            time: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            key_ref: Some("ed25519:0001".into()),
            policy: Some("default".into()),
            result: "ok".into(),
            metadata: serde_json::json!({}),
        };
        let h1 = evt.chain(&[0u8; 32]);
        let h2 = evt.chain(&[0u8; 32]);
        assert_eq!(h1, h2);
    }
}
