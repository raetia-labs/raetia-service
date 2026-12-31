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
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::openbao::OpenBaoError;
use crate::AppState;

#[derive(Debug, Deserialize, ToSchema)]
pub struct SignRequest {
    pub key_id: Uuid,

    // ---- payload input (exactly one of the two) --------------------------
    /// Base64 payload to sign — the current (pre-Track N) shape. Sign bytes
    /// as-is; the server does nothing to the content.
    pub payload_b64: Option<String>,
    /// JSON payload to sign — Track N·N1. The server canonicalises it via
    /// RFC 8785 JCS before signing, so a counterparty can re-canonicalise
    /// the same object and verify without matching whitespace, key order,
    /// or number formatting.
    #[schema(value_type = Option<Object>)]
    pub payload_json: Option<serde_json::Value>,

    // ---- output format ----------------------------------------------------
    /// "raw" (default, backwards-compatible) returns the signature only.
    /// "ngsi-ld" wraps the signed payload as an NGSI-LD entity with a
    /// `raetiaSignature` Property attached, ready to post to an NGSI-LD
    /// context broker.
    #[serde(default)]
    pub format: SignFormat,

    /// Extra @context URLs to include in the NGSI-LD envelope. Typically
    /// a FIWARE Smart Data Models context (e.g. for Invoice, Shipment,
    /// Device). Only honoured when `format = "ngsi-ld"`.
    #[serde(default)]
    pub contexts: Vec<String>,

    /// Optional free-form actor for the event, e.g. "user:alice@customer.com".
    pub actor: Option<String>,
    /// Optional policy reference (name of the policy that permitted this sign).
    pub policy: Option<String>,
}

/// Envelope the signed bytes come back wrapped in.
#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq, Clone, Copy, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SignFormat {
    /// Signature only — the current pre-Track-N shape.
    #[default]
    Raw,
    /// NGSI-LD entity with a `raetiaSignature` Property attached. Caller
    /// must supply `payload_json` (not `payload_b64`).
    NgsiLd,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignResponse {
    pub signature_b64: String,
    pub key_id: Uuid,
    pub tenant_id: Uuid,
    pub event: EventOut,
    /// Present only when the request used `format = "ngsi-ld"`. Carries the
    /// payload wrapped in an NGSI-LD entity with `raetiaSignature` attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub signed_entity: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize, Clone, ToSchema)]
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
    #[schema(value_type = Object)]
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
    #[error("exactly one of payload_b64 or payload_json is required")]
    PayloadRequired,
    #[error("payload_b64 and payload_json are mutually exclusive")]
    PayloadAmbiguous,
    #[error("format = 'ngsi-ld' requires payload_json (not payload_b64)")]
    NgsiLdNeedsJson,
    #[error("JCS canonicalisation of payload_json failed: {0}")]
    JcsFailed(String),
    #[error(
        "sandbox key {key_id} has reached the per-key sign cap ({cap}). \
         Call POST /v1/demo/sandbox/reset to clear it, or use a different \
         key under the same sandbox tenant."
    )]
    SandboxSignCapExceeded { key_id: Uuid, cap: i64 },
    #[error("openbao error: {0}")]
    OpenBao(#[from] OpenBaoError),
    #[error("database error")]
    Db(#[from] sqlx::Error),
}

impl axum::response::IntoResponse for SignError {
    fn into_response(self) -> axum::response::Response {
        let (status, msg) = match &self {
            SignError::KeyNotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            SignError::BadPayloadB64
            | SignError::PayloadRequired
            | SignError::PayloadAmbiguous
            | SignError::NgsiLdNeedsJson
            | SignError::JcsFailed(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            SignError::SandboxSignCapExceeded { .. } => {
                (StatusCode::TOO_MANY_REQUESTS, self.to_string())
            }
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

#[utoipa::path(
    post,
    path = "/v1/sign",
    tag = "sign",
    request_body = SignRequest,
    responses(
        (status = 201, description = "Signed. The payload was canonicalised (JCS for payload_json, bytes-as-is for payload_b64), signed with Ed25519 inside OpenBao, and the signing event was appended to the tenant's hash-chained event log.", body = SignResponse),
        (status = 400, description = "Missing/ambiguous payload, bad base64, or NGSI-LD envelope requested without payload_json"),
        (status = 401, description = "Missing or invalid X-Raetia-Key"),
        (status = 404, description = "Key does not exist"),
        (status = 429, description = "Sandbox key has reached the per-key sign cap (SANDBOX_MAX_SIGNS_PER_KEY)"),
        (status = 502, description = "OpenBao error"),
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Json(req): Json<SignRequest>,
) -> Result<(StatusCode, Json<SignResponse>), SignError> {
    // Look up the key (+ tenant + lei/plei/legal_name for the authority
    // field and the NGSI-LD envelope's raetiaSignature value).
    // Also pick up t.is_sandbox so we can enforce the per-key sign cap
    // on sandbox tenants (Phase C·P1).
    #[allow(clippy::type_complexity)]
    let row: Option<(
        Uuid,
        Uuid,
        String,
        Option<String>,
        Option<String>,
        String,
        bool,
    )> = sqlx::query_as(
        "SELECT k.key_id, k.tenant_id, k.openbao_ref, t.v_lei, t.p_lei, t.legal_name, t.is_sandbox
             FROM keys k
             JOIN tenants t ON t.tenant_id = k.tenant_id
             WHERE k.key_id = $1 AND k.status = 'active'",
    )
    .bind(req.key_id)
    .fetch_optional(&state.db)
    .await?;

    let (key_id, tenant_id, openbao_ref, v_lei, p_lei, legal_name, is_sandbox) =
        row.ok_or(SignError::KeyNotFound(req.key_id))?;

    // Sandbox cap: count prior sign events for this key and refuse if
    // the cap is already reached. Real tenants bypass the check.
    if is_sandbox {
        let cap = state.config.sandbox_max_signs_per_key;
        let (existing,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM events WHERE action = 'sign' AND object = $1",
        )
        .bind(format!("key:{key_id}"))
        .fetch_one(&state.db)
        .await?;
        if existing >= cap {
            tracing::info!(
                %tenant_id, %key_id, existing, cap,
                "sandbox signs-per-key cap hit — returning 429"
            );
            return Err(SignError::SandboxSignCapExceeded { key_id, cap });
        }
    }

    // Resolve the payload bytes. Exactly one of payload_b64 / payload_json
    // is required; the chosen input mode also decides what we can offer in
    // the response's `signed_entity` field.
    let (payload, source_json): (Vec<u8>, Option<serde_json::Value>) = match (
        req.payload_b64.as_deref(),
        req.payload_json.as_ref(),
    ) {
        (Some(b64), None) => {
            if req.format == SignFormat::NgsiLd {
                return Err(SignError::NgsiLdNeedsJson);
            }
            let bytes = B64
                .decode(b64.as_bytes())
                .map_err(|_| SignError::BadPayloadB64)?;
            (bytes, None)
        }
        (None, Some(json)) => {
            // RFC 8785 JCS canonicalisation — deterministic bytes a
            // counterparty can reproduce from the same JSON object and
            // verify against the signature without matching whitespace,
            // key order, or number formatting.
            let canonical = serde_jcs::to_vec(json)
                .map_err(|e| SignError::JcsFailed(e.to_string()))?;
            (canonical, Some(json.clone()))
        }
        (None, None) => return Err(SignError::PayloadRequired),
        (Some(_), Some(_)) => return Err(SignError::PayloadAmbiguous),
    };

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

    // NGSI-LD envelope (Track N·N1). Only when the caller asked for it AND
    // supplied JSON input — enforced earlier via NgsiLdNeedsJson.
    let signed_entity = if req.format == SignFormat::NgsiLd {
        source_json.as_ref().map(|input| {
            wrap_ngsi_ld(
                input,
                &req.contexts,
                &signature,
                key_id,
                tenant_id,
                &legal_name,
                v_lei.as_deref(),
                now,
                &payload_hash_hex,
                seq.0,
                &state.config.public_base_url,
            )
        })
    } else {
        None
    };

    Ok((
        StatusCode::CREATED,
        Json(SignResponse {
            signature_b64: B64.encode(&signature),
            key_id,
            tenant_id,
            event: out,
            signed_entity,
        }),
    ))
}

/// Wrap a signed JSON payload as an NGSI-LD entity carrying a
/// `raetiaSignature` Property. The output is `application/ld+json`-shaped
/// — ready to POST straight into an NGSI-LD context broker.
///
/// Rules:
/// * If `input` is a JSON object, we start from a clone of it; otherwise we
///   wrap it under an `"value"` field on a fresh object.
/// * `@context` is forced to the array shape: [NGSI-LD core, Raetia
///   context, ...caller-supplied contexts].  Any `@context` the caller
///   embedded in `input` is preserved by appending its entries after the
///   two mandatory ones.
/// * `id` defaults to `urn:ngsi-ld:RaetiaSigned:<event_hash_prefix>` and
///   `type` to `"RaetiaSignedEntity"` only if the input did not supply
///   them. Callers using FIWARE Smart Data Models set these themselves.
/// * `raetiaSignature` is attached as an NGSI-LD Property with a
///   deterministic shape; see `docs/ngsi-ld.md`.
#[allow(clippy::too_many_arguments)]
fn wrap_ngsi_ld(
    input: &serde_json::Value,
    extra_contexts: &[String],
    signature: &[u8],
    key_id: Uuid,
    tenant_id: Uuid,
    legal_name: &str,
    lei: Option<&str>,
    signed_at: chrono::DateTime<chrono::Utc>,
    event_hash_hex: &str,
    event_seq: i64,
    public_base_url: &str,
) -> serde_json::Value {
    use serde_json::{json, Value};

    const NGSI_LD_CORE: &str =
        "https://uri.etsi.org/ngsi-ld/v1/ngsi-ld-core-context-v1.8.jsonld";

    let raetia_ctx = format!("{public_base_url}/ngsi-ld/context/v1");

    // Start from the input object (or wrap a non-object input).
    let mut entity: serde_json::Map<String, Value> = match input {
        Value::Object(m) => m.clone(),
        other => {
            let mut m = serde_json::Map::new();
            m.insert("value".into(), other.clone());
            m
        }
    };

    // Preserve any caller @context then rebuild in canonical order.
    let caller_ctx = entity.remove("@context");
    let mut ctx_list: Vec<Value> = vec![
        Value::String(NGSI_LD_CORE.into()),
        Value::String(raetia_ctx),
    ];
    for c in extra_contexts {
        ctx_list.push(Value::String(c.clone()));
    }
    if let Some(cc) = caller_ctx {
        match cc {
            Value::Array(a) => ctx_list.extend(a),
            other => ctx_list.push(other),
        }
    }
    entity.insert("@context".into(), Value::Array(ctx_list));

    // Default id / type if the caller did not supply them.
    entity
        .entry("id".to_string())
        .or_insert_with(|| {
            Value::String(format!(
                "urn:ngsi-ld:RaetiaSigned:{}",
                &event_hash_hex[..16.min(event_hash_hex.len())]
            ))
        });
    entity
        .entry("type".to_string())
        .or_insert_with(|| Value::String("RaetiaSignedEntity".into()));

    // raetiaSignature Property.
    let mut sig_value = serde_json::Map::new();
    sig_value.insert("algorithm".into(), json!("Ed25519"));
    sig_value.insert("signatureB64".into(), json!(B64.encode(signature)));
    sig_value.insert("keyId".into(), json!(key_id.to_string()));
    sig_value.insert("tenantId".into(), json!(tenant_id.to_string()));
    sig_value.insert("legalName".into(), json!(legal_name));
    if let Some(l) = lei {
        sig_value.insert("lei".into(), json!(l));
    }
    sig_value.insert("signedAt".into(), json!(signed_at.to_rfc3339()));
    sig_value.insert("canonicalization".into(), json!("RFC8785-JCS"));
    sig_value.insert("eventHashHex".into(), json!(event_hash_hex));
    sig_value.insert("eventSeq".into(), json!(event_seq));

    entity.insert(
        "raetiaSignature".into(),
        json!({
            "type":  "Property",
            "value": Value::Object(sig_value),
        }),
    );

    Value::Object(entity)
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct EventsQuery {
    pub tenant_id: Uuid,
    /// Starting sequence (exclusive). Defaults to 0 — returns from the beginning.
    pub from_seq: Option<i64>,
    /// Page size. Defaults to 500, capped at 5000.
    pub limit: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "events",
    params(EventsQuery),
    responses(
        (status = 200, description = "Hash-chained event log in signing order. Each event carries actor, authority, action, key_ref, result, metadata, and prev_hash/hash hex pointers.", body = Vec<EventOut>),
    )
)]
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

#[derive(Debug, Serialize, ToSchema)]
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

#[derive(Debug, Deserialize, IntoParams)]
pub struct VerifyQuery {
    pub tenant_id: Uuid,
}

#[utoipa::path(
    get,
    path = "/v1/verify",
    tag = "verify",
    params(VerifyQuery),
    responses(
        (status = 200, description = "Chain replay. `ok=true` with last_seq + last_hash_hex on a clean chain; `ok=false` with first_bad_seq + reason when any event fails hash-link validation.", body = VerifyResponse),
    )
)]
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

    // --- NGSI-LD envelope (Track N·N1) -----------------------------------
    fn now_fixed() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::<chrono::Utc>::from_timestamp(1_700_000_000, 0).unwrap()
    }

    #[test]
    fn wrap_ngsi_ld_object_input_preserves_fields_and_adds_signature() {
        let input = serde_json::json!({
            "id": "urn:ngsi-ld:Invoice:INV-42",
            "type": "Invoice",
            "amount": { "type": "Property", "value": 1234 }
        });
        let out = wrap_ngsi_ld(
            &input,
            &["https://smart-data-models.example/invoice.jsonld".into()],
            b"\x01\x02\x03",
            Uuid::nil(),
            Uuid::nil(),
            "Acme AG",
            Some("5493001KJTIIGC8Y1R12"),
            now_fixed(),
            "deadbeef",
            7,
            "https://api.raetia.swiss",
        );
        let obj = out.as_object().expect("entity is a JSON object");
        // Caller-supplied id / type survive.
        assert_eq!(obj["id"], "urn:ngsi-ld:Invoice:INV-42");
        assert_eq!(obj["type"], "Invoice");
        // @context has the two mandatory entries first + the extra.
        let ctx = obj["@context"].as_array().expect("@context is an array");
        assert_eq!(ctx.len(), 3);
        assert!(ctx[0].as_str().unwrap().contains("ngsi-ld-core-context"));
        assert_eq!(ctx[1], "https://api.raetia.swiss/ngsi-ld/context/v1");
        assert_eq!(ctx[2], "https://smart-data-models.example/invoice.jsonld");
        // raetiaSignature is a Property with the expected fields.
        let sig = &obj["raetiaSignature"];
        assert_eq!(sig["type"], "Property");
        let v = &sig["value"];
        assert_eq!(v["algorithm"], "Ed25519");
        assert_eq!(v["canonicalization"], "RFC8785-JCS");
        assert_eq!(v["legalName"], "Acme AG");
        assert_eq!(v["lei"], "5493001KJTIIGC8Y1R12");
        assert_eq!(v["eventHashHex"], "deadbeef");
        assert_eq!(v["eventSeq"], 7);
        assert!(v["signatureB64"].as_str().unwrap().len() >= 4);
    }

    #[test]
    fn wrap_ngsi_ld_defaults_id_and_type_when_missing() {
        let input = serde_json::json!({ "note": "no id/type" });
        let out = wrap_ngsi_ld(
            &input,
            &[],
            b"sig",
            Uuid::nil(),
            Uuid::nil(),
            "Acme",
            None,
            now_fixed(),
            "abcdef0123456789aa",
            1,
            "https://api.raetia.swiss",
        );
        let obj = out.as_object().unwrap();
        assert_eq!(obj["type"], "RaetiaSignedEntity");
        assert!(obj["id"]
            .as_str()
            .unwrap()
            .starts_with("urn:ngsi-ld:RaetiaSigned:abcdef0123456789"));
        // lei is omitted when None.
        assert!(obj["raetiaSignature"]["value"].get("lei").is_none());
    }

    #[test]
    fn wrap_ngsi_ld_non_object_input_is_wrapped_under_value() {
        let input = serde_json::json!("just a string");
        let out = wrap_ngsi_ld(
            &input,
            &[],
            b"sig",
            Uuid::nil(),
            Uuid::nil(),
            "Acme",
            None,
            now_fixed(),
            "feedface",
            1,
            "https://api.raetia.swiss",
        );
        assert_eq!(out["value"], "just a string");
        assert_eq!(out["type"], "RaetiaSignedEntity");
    }

    #[test]
    fn wrap_ngsi_ld_preserves_caller_supplied_at_context() {
        let input = serde_json::json!({
            "@context": ["https://example.org/caller.jsonld"],
            "id": "urn:x:1",
            "type": "Thing"
        });
        let out = wrap_ngsi_ld(
            &input,
            &[],
            b"sig",
            Uuid::nil(),
            Uuid::nil(),
            "Acme",
            None,
            now_fixed(),
            "01",
            1,
            "https://api.raetia.swiss",
        );
        let ctx = out["@context"].as_array().unwrap();
        // Core + Raetia come first, caller's entries are appended.
        assert_eq!(ctx.len(), 3);
        assert_eq!(ctx[2], "https://example.org/caller.jsonld");
    }
}
