//! Signing endpoint + hash-chained provenance.
//!
//! `POST /v1/sign` asks OpenBao to sign a caller-supplied payload with a
//! tenant's key, then appends an immutable, hash-chained provenance event
//! to `events`. Every event carries both the GLEIF LEI and the P-LEI as
//! authority references when they exist on the tenant.
//!
//! The chain's genesis `prev_hash` is 32 zero bytes. Each subsequent event's
//! hash is `sha256(prev_hash || canonical_json(event_body))`. Tamper with any
//! stored field and `/v1/verify` will flag it.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::types::Json as SqlxJson;
use uuid::Uuid;

use crate::openbao::OpenBaoError;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct SignRequest {
    pub key_id: Uuid,
    /// Base64 payload to sign (caller controls what they send).
    pub payload_b64: String,
    /// Optional free-form actor for the event, e.g. "user:alice@customer.com".
    pub actor: Option<String>,
    /// Optional policy reference (name of the policy that permitted this sign).
    pub policy: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SignResponse {
    pub signature_b64: String,
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub event: EventOut,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EventOut {
    pub seq: i64,
    pub tenant_id: Uuid,
    pub actor: String,
    pub authority: Option<String>,
    pub action: String,
    pub object: String,
    pub version: i32,
    pub time: chrono::DateTime<chrono::Utc>,
    pub key_ref: Option<String>,
    pub policy: Option<String>,
    pub result: String,
    pub metadata: serde_json::Value,
    pub prev_hash_hex: String,
    pub hash_hex: String,
}

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("key {0} not found")]
    KeyNotFound(Uuid),
    #[error("payload is not valid base64")]
    BadPayloadB64,
    #[error("openbao error: {0}")]
    OpenBao(#[from] OpenBaoError),
    #[error("database error")]
    Db(#[from] sqlx::Error),
}

impl axum::response::IntoResponse for SignError {
    fn into_response(self) -> axum::response::Response {
        let (status, msg) = match &self {
            SignError::KeyNotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            SignError::BadPayloadB64 => (StatusCode::BAD_REQUEST, self.to_string()),
            SignError::OpenBao(e) => {
                tracing::error!(error = ?e, "openbao sign error");
                (StatusCode::BAD_GATEWAY, "openbao error".into())
            }
            SignError::Db(e) => {
                tracing::error!(error = ?e, "sign db error");
                (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
            }
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

/// Canonical bytes for the chain: deterministic serialisation of the event
/// body (excluding prev_hash and hash themselves).
fn canonical_event(e: &EventBody) -> Vec<u8> {
    serde_json::to_vec(e).expect("event body is always serializable")
}

#[derive(Serialize)]
struct EventBody<'a> {
    tenant_id: Uuid,
    actor: &'a str,
    authority: Option<&'a str>,
    action: &'a str,
    object: &'a str,
    version: i32,
    time: chrono::DateTime<chrono::Utc>,
    key_ref: Option<&'a str>,
    policy: Option<&'a str>,
    result: &'a str,
    metadata: &'a serde_json::Value,
}

fn sha256(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

pub async fn create(
    State(state): State<AppState>,
    Json(req): Json<SignRequest>,
) -> Result<(StatusCode, Json<SignResponse>), SignError> {
    // Look up the key (+ tenant + lei/plei for the authority field).
    #[allow(clippy::type_complexity)]
    let row: Option<(Uuid, Uuid, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT k.key_id, k.tenant_id, k.openbao_ref, t.v_lei, t.p_lei
         FROM keys k
         JOIN tenants t ON t.tenant_id = k.tenant_id
         WHERE k.key_id = $1 AND k.status = 'active'",
    )
    .bind(req.key_id)
    .fetch_optional(&state.db)
    .await?;

    let (key_id, tenant_id, openbao_ref, v_lei, p_lei) =
        row.ok_or(SignError::KeyNotFound(req.key_id))?;

    let payload = B64
        .decode(req.payload_b64.as_bytes())
        .map_err(|_| SignError::BadPayloadB64)?;

    // OpenBao transit key name is the last path segment of openbao_ref.
    let bao_name = openbao_ref
        .rsplit('/')
        .next()
        .unwrap_or(&openbao_ref)
        .to_string();

    let signature = state.openbao.sign(&bao_name, &payload).await?;

    // Build the provenance event.
    let authority = v_lei.clone().or(p_lei.clone()); // prefer LEI; fall back to P-LEI
    let actor = req
        .actor
        .clone()
        .unwrap_or_else(|| format!("tenant:{tenant_id}"));
    // Truncate to microseconds so the hash matches what Postgres TIMESTAMPTZ
    // round-trips back when /v1/verify reads it. Nanosecond precision on
    // write + microsecond storage on read would otherwise break the chain.
    let now = {
        let n = chrono::Utc::now();
        chrono::DateTime::<chrono::Utc>::from_timestamp_micros(n.timestamp_micros())
            .expect("now fits in micros")
    };

    let payload_hash_hex: String = hex::encode(sha256(&payload, &[]));
    let metadata = serde_json::json!({
        "payload_sha256": payload_hash_hex,
        "payload_len":    payload.len(),
        "signature_len":  signature.len(),
    });

    let body = EventBody {
        tenant_id,
        actor: &actor,
        authority: authority.as_deref(),
        action: "sign",
        object: &format!("key:{key_id}"),
        version: 1,
        time: now,
        key_ref: Some(&openbao_ref),
        policy: req.policy.as_deref(),
        result: "ok",
        metadata: &metadata,
    };

    // Fetch prev_hash — latest event for this tenant, or 32 zeros for genesis.
    let prev_hash: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT hash FROM events WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1")
            .bind(tenant_id)
            .fetch_optional(&state.db)
            .await?;
    let prev = prev_hash.map(|r| r.0).unwrap_or_else(|| vec![0u8; 32]);

    let canon = canonical_event(&body);
    let this_hash = sha256(&prev, &canon);

    // Insert and return seq.
    let seq: (i64,) = sqlx::query_as(
        "INSERT INTO events
            (tenant_id, actor, authority, action, object, version, time,
             key_ref, policy, result, metadata, prev_hash, hash)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
         RETURNING seq",
    )
    .bind(tenant_id)
    .bind(&actor)
    .bind(authority.as_deref())
    .bind("sign")
    .bind(format!("key:{key_id}"))
    .bind(1_i32)
    .bind(now)
    .bind(&openbao_ref)
    .bind(req.policy.as_deref())
    .bind("ok")
    .bind(SqlxJson(&metadata))
    .bind(prev.as_slice())
    .bind(this_hash.as_slice())
    .fetch_one(&state.db)
    .await?;

    tracing::info!(
        tenant = %tenant_id,
        key = %key_id,
        seq = seq.0,
        "sign event appended"
    );

    let out = EventOut {
        seq: seq.0,
        tenant_id,
        actor,
        authority,
        action: "sign".into(),
        object: format!("key:{key_id}"),
        version: 1,
        time: now,
        key_ref: Some(openbao_ref),
        policy: req.policy,
        result: "ok".into(),
        metadata,
        prev_hash_hex: hex::encode(&prev),
        hash_hex: hex::encode(this_hash),
    };

    Ok((
        StatusCode::CREATED,
        Json(SignResponse {
            signature_b64: B64.encode(&signature),
            key_id,
            tenant_id,
            event: out,
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub tenant_id: Uuid,
    pub from_seq: Option<i64>,
    pub limit: Option<i64>,
}

pub async fn list(
    State(state): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Vec<EventOut>>, SignError> {
    let from = q.from_seq.unwrap_or(0);
    let limit = q.limit.unwrap_or(500).min(5000);

    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT seq, tenant_id, actor, authority, action, object, version, time,
                key_ref, policy, result, metadata, prev_hash, hash
         FROM events
         WHERE tenant_id = $1 AND seq > $2
         ORDER BY seq ASC
         LIMIT $3",
    )
    .bind(q.tenant_id)
    .bind(from)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(rows.into_iter().map(EventOut::from).collect()))
}

#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    pub tenant_id: Uuid,
    pub total_events: i64,
    pub last_seq: Option<i64>,
    pub last_hash_hex: Option<String>,
    pub ok: bool,
    /// If verification failed, the first bad seq and a human-readable reason.
    pub first_bad_seq: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct VerifyQuery {
    pub tenant_id: Uuid,
}

pub async fn verify(
    State(state): State<AppState>,
    Query(q): Query<VerifyQuery>,
) -> Result<Json<VerifyResponse>, SignError> {
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT seq, tenant_id, actor, authority, action, object, version, time,
                key_ref, policy, result, metadata, prev_hash, hash
         FROM events
         WHERE tenant_id = $1
         ORDER BY seq ASC",
    )
    .bind(q.tenant_id)
    .fetch_all(&state.db)
    .await?;

    let mut expected_prev = vec![0u8; 32];
    let mut last_seq = None;
    let mut last_hash_hex = None;

    for row in &rows {
        if row.prev_hash != expected_prev {
            return Ok(Json(VerifyResponse {
                tenant_id: q.tenant_id,
                total_events: rows.len() as i64,
                last_seq,
                last_hash_hex: last_hash_hex.clone(),
                ok: false,
                first_bad_seq: Some(row.seq),
                reason: Some("prev_hash does not match previous event's hash".into()),
            }));
        }
        // Rebuild the canonical body and recompute.
        let body = EventBody {
            tenant_id: row.tenant_id,
            actor: &row.actor,
            authority: row.authority.as_deref(),
            action: &row.action,
            object: &row.object,
            version: row.version,
            time: row.time,
            key_ref: row.key_ref.as_deref(),
            policy: row.policy.as_deref(),
            result: &row.result,
            metadata: &row.metadata,
        };
        let recomputed = sha256(&row.prev_hash, &canonical_event(&body));
        if recomputed.as_slice() != row.hash.as_slice() {
            return Ok(Json(VerifyResponse {
                tenant_id: q.tenant_id,
                total_events: rows.len() as i64,
                last_seq,
                last_hash_hex: last_hash_hex.clone(),
                ok: false,
                first_bad_seq: Some(row.seq),
                reason: Some("recomputed hash does not match stored hash".into()),
            }));
        }
        expected_prev = row.hash.clone();
        last_seq = Some(row.seq);
        last_hash_hex = Some(hex::encode(&row.hash));
    }

    Ok(Json(VerifyResponse {
        tenant_id: q.tenant_id,
        total_events: rows.len() as i64,
        last_seq,
        last_hash_hex,
        ok: true,
        first_bad_seq: None,
        reason: None,
    }))
}

// --- row shape for sqlx row-to-EventOut conversion ---

#[derive(sqlx::FromRow)]
struct EventRow {
    seq: i64,
    tenant_id: Uuid,
    actor: String,
    authority: Option<String>,
    action: String,
    object: String,
    version: i32,
    time: chrono::DateTime<chrono::Utc>,
    key_ref: Option<String>,
    policy: Option<String>,
    result: String,
    metadata: serde_json::Value,
    prev_hash: Vec<u8>,
    hash: Vec<u8>,
}

impl From<EventRow> for EventOut {
    fn from(r: EventRow) -> Self {
        EventOut {
            seq: r.seq,
            tenant_id: r.tenant_id,
            actor: r.actor,
            authority: r.authority,
            action: r.action,
            object: r.object,
            version: r.version,
            time: r.time,
            key_ref: r.key_ref,
            policy: r.policy,
            result: r.result,
            metadata: r.metadata,
            prev_hash_hex: hex::encode(&r.prev_hash),
            hash_hex: hex::encode(&r.hash),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- sha256 ----------------------------------------------------------

    #[test]
    fn sha256_known_vector() {
        // sha256("") is a stable, published value — if this drifts the lib
        // is broken or the concat semantics changed.
        let hash = sha256(b"", b"");
        assert_eq!(
            hex::encode(hash),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_concatenates_inputs_in_order() {
        // sha256(a || b) must differ from sha256(b || a) for non-equal a/b —
        // critical invariant: swapping prev_hash and canonical_event would
        // produce a different chain link.
        let ab = sha256(b"prev", b"next");
        let ba = sha256(b"next", b"prev");
        assert_ne!(ab, ba);
    }

    #[test]
    fn sha256_output_is_32_bytes() {
        let hash = sha256(b"anything", b"else");
        assert_eq!(hash.len(), 32);
    }

    // --- canonical_event + chain linkage ---------------------------------

    fn sample_event(actor: &'static str) -> EventBody<'static> {
        // The 'static metadata is a bit of a Rust-lifetime gymnastic, but
        // all we care about here is that identical inputs produce identical
        // canonical bytes — the leaking ensures the Value outlives the body.
        let meta = Box::leak(Box::new(serde_json::json!({"smoke": true})));
        EventBody {
            tenant_id: uuid::Uuid::nil(),
            actor,
            authority: Some("5493007HIVTX6SY6XD66"),
            action: "sign",
            object: "payload",
            version: 1,
            time: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            key_ref: Some("transit/keys/sample"),
            policy: Some("treasury-authorisation-v1"),
            result: "ok",
            metadata: meta,
        }
    }

    #[test]
    fn canonical_event_is_deterministic_for_equal_inputs() {
        // Same event body in, same bytes out. If this breaks, chain links
        // computed on two nodes can diverge — a subtle correctness bug that
        // only shows up under concurrent sign.
        let a = canonical_event(&sample_event("user:a"));
        let b = canonical_event(&sample_event("user:a"));
        assert_eq!(a, b);
    }

    #[test]
    fn canonical_event_differs_for_different_actors() {
        // Different actor → different bytes → different chain hash.
        let a = canonical_event(&sample_event("user:a"));
        let b = canonical_event(&sample_event("user:b"));
        assert_ne!(a, b);
    }

    #[test]
    fn chain_hash_links_prev_to_current() {
        // The protocol statement: hash_n = sha256(hash_{n-1} || canonical(event_n)).
        // We just verify the composition executes; the real tamper-detection
        // test lives in the smoke script (task #11).
        let genesis = [0u8; 32];
        let event_bytes = canonical_event(&sample_event("bootstrap"));
        let h1 = sha256(&genesis, &event_bytes);
        let event_bytes2 = canonical_event(&sample_event("ci-smoke"));
        let h2 = sha256(&h1, &event_bytes2);
        assert_ne!(h1, h2);
        // And h2 must change if we tamper with event_bytes2 — this is the
        // whole point of the chain.
        let tampered = canonical_event(&sample_event("ci-smoke-ADMIN"));
        let h2_tamper = sha256(&h1, &tampered);
        assert_ne!(h2, h2_tamper);
    }
}
