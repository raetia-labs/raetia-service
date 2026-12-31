//! Tenant endpoints.
//!
//! A tenant is the app-provider's customer inside Raetia. Creation binds
//! the tenant to a verified legal entity, via one or both authorities:
//!
//!   - **GLEIF LEI** (regulated-sector tenants) — live lookup against
//!     api.gleif.org, must be status ISSUED.
//!   - **OpenCorporates P-LEI** (everyone else) — live lookup against
//!     api.opencorporates.com, must be currently active.
//!
//! At least one authority is required; both can be supplied for the strongest
//! identity binding.

use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlxJson;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::identity::gleif::{GleifError, GleifRecord};
use crate::identity::opencorporates::{CompanyRef, OcError, OcRecord};
use crate::AppState;

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateTenantRequest {
    /// GLEIF LEI (20-char alphanumeric). Optional.
    pub lei: Option<String>,
    /// OpenCorporates company reference. Optional. Full shape depends on the
    /// identity module; see `GET /openapi.json` on a successor release.
    #[schema(value_type = Option<Object>)]
    pub company_ref: Option<CompanyRef>,
    /// Display name override; defaults to the authoritative legal name.
    pub display: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreateTenantResponse {
    pub tenant_id: Uuid,
    pub display: String,
    pub lei: Option<String>,
    pub p_lei: Option<String>,
    /// Full GLEIF record for this LEI when the GLEIF path was taken.
    #[schema(value_type = Option<Object>)]
    pub gleif: Option<GleifRecord>,
    /// Full OpenCorporates record for this company when the OC path was taken.
    #[schema(value_type = Option<Object>)]
    pub opencorporates: Option<OcRecord>,
}

#[derive(Debug, thiserror::Error)]
pub enum TenantError {
    #[error("at least one of `lei` or `company_ref` is required")]
    NoAuthority,
    #[error("invalid LEI format: must be 20 alphanumeric characters")]
    InvalidLei,
    #[error("GLEIF and OpenCorporates disagree on legal name: '{gleif}' vs '{oc}'")]
    AuthorityDisagreement { gleif: String, oc: String },
    #[error("GLEIF verification failed: {0}")]
    Gleif(#[from] GleifError),
    #[error("OpenCorporates verification failed: {0}")]
    Oc(#[from] OcError),
    #[error("database error")]
    Db(#[from] sqlx::Error),
    #[error("tenant for this authority already exists")]
    AlreadyExists,
}

impl axum::response::IntoResponse for TenantError {
    fn into_response(self) -> axum::response::Response {
        let (status, msg) = match &self {
            TenantError::NoAuthority
            | TenantError::InvalidLei
            | TenantError::AuthorityDisagreement { .. } => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }

            TenantError::Gleif(GleifError::NotFound(_))
            | TenantError::Gleif(GleifError::NotIssued(_)) => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }
            TenantError::Gleif(_) => (StatusCode::BAD_GATEWAY, self.to_string()),

            TenantError::Oc(OcError::NotFound { .. })
            | TenantError::Oc(OcError::NotActive(_))
            | TenantError::Oc(OcError::InvalidRef(_)) => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }
            TenantError::Oc(_) => (StatusCode::BAD_GATEWAY, self.to_string()),

            TenantError::AlreadyExists => (StatusCode::CONFLICT, self.to_string()),
            TenantError::Db(e) => {
                tracing::error!(error = ?e, "tenant db error");
                (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
            }
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

fn validate_lei(lei: &str) -> Result<(), TenantError> {
    if lei.len() == 20 && lei.chars().all(|c| c.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(TenantError::InvalidLei)
    }
}

/// Normalise names before comparing GLEIF ↔ OpenCorporates legal names.
/// Strips whitespace, punctuation, common suffixes; uppercases.
fn normalise_name(s: &str) -> String {
    let mut n = s.to_uppercase();
    for suffix in [
        " AG", " SA", " S.A.", " LTD", " LTD.", " LIMITED", " GMBH", " PLC", " INC", " INC.",
        " CORP", " CORP.", " LLC", " N.V.", " NV", " SRL", " SARL", " OY", " AB",
    ] {
        if n.ends_with(suffix) {
            n.truncate(n.len() - suffix.len());
        }
    }
    n.chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>()
}

#[utoipa::path(
    post,
    path = "/v1/tenants",
    tag = "tenants",
    request_body = CreateTenantRequest,
    responses(
        (status = 201, description = "Tenant created and bound to at least one verified authority", body = CreateTenantResponse),
        (status = 400, description = "Missing or malformed authority, or the two authorities disagreed on legal name"),
        (status = 401, description = "Missing or invalid X-Raetia-Key"),
        (status = 409, description = "A tenant for this authority already exists"),
        (status = 502, description = "GLEIF or OpenCorporates lookup failed"),
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Json(req): Json<CreateTenantRequest>,
) -> Result<(StatusCode, Json<CreateTenantResponse>), TenantError> {
    if req.lei.is_none() && req.company_ref.is_none() {
        return Err(TenantError::NoAuthority);
    }

    // --- GLEIF path (optional) ---
    let gleif_record: Option<GleifRecord> = if let Some(lei_in) = &req.lei {
        let lei = lei_in.trim().to_uppercase();
        validate_lei(&lei)?;

        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT tenant_id FROM tenants
             WHERE v_lei = $1 AND is_sandbox = FALSE LIMIT 1",
        )
        .bind(&lei)
        .fetch_optional(&state.db)
        .await?;
        if existing.is_some() {
            return Err(TenantError::AlreadyExists);
        }

        Some(state.gleif.lookup(&lei).await?)
    } else {
        None
    };

    // --- OpenCorporates path (optional) ---
    let oc_record: Option<OcRecord> = if let Some(cref) = &req.company_ref {
        let record = state.opencorporates.lookup(cref).await?;

        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT tenant_id FROM tenants
             WHERE p_lei = $1 AND is_sandbox = FALSE LIMIT 1",
        )
        .bind(&record.p_lei)
        .fetch_optional(&state.db)
        .await?;
        if existing.is_some() {
            return Err(TenantError::AlreadyExists);
        }

        Some(record)
    } else {
        None
    };

    // --- If both authorities supplied, sanity-check the name match ---
    if let (Some(g), Some(o)) = (&gleif_record, &oc_record) {
        let gn = normalise_name(&g.legal_name);
        let on = normalise_name(&o.name);
        if !gn.is_empty() && !on.is_empty() && gn != on {
            return Err(TenantError::AuthorityDisagreement {
                gleif: g.legal_name.clone(),
                oc: o.name.clone(),
            });
        }
    }

    // --- Insert ---
    let tenant_id = Uuid::now_v7();
    let display = req
        .display
        .clone()
        .or_else(|| gleif_record.as_ref().map(|g| g.legal_name.clone()))
        .or_else(|| oc_record.as_ref().map(|o| o.name.clone()))
        .unwrap_or_else(|| "(unnamed)".into());

    let lei_opt = gleif_record.as_ref().map(|g| g.lei.clone());
    let plei_opt = oc_record.as_ref().map(|o| o.p_lei.clone());

    // Legal name for cert subjects (ETSI 319 412-1) and reporting.
    // Prefer GLEIF (authoritative for LEI holders); fall back to OpenCorporates.
    let legal_name = gleif_record
        .as_ref()
        .map(|g| g.legal_name.clone())
        .or_else(|| oc_record.as_ref().map(|o| o.name.clone()))
        .unwrap_or_else(|| display.clone());

    sqlx::query(
        "INSERT INTO tenants (tenant_id, p_lei, v_lei, display, legal_name, metadata)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(tenant_id)
    .bind(plei_opt.as_deref())
    .bind(lei_opt.as_deref())
    .bind(&display)
    .bind(&legal_name)
    .bind(SqlxJson(serde_json::json!({
        "gleif": &gleif_record,
        "opencorporates": &oc_record,
        "bound_at": chrono::Utc::now(),
    })))
    .execute(&state.db)
    .await?;

    tracing::info!(%tenant_id, lei = ?lei_opt, p_lei = ?plei_opt, "tenant created");

    Ok((
        StatusCode::CREATED,
        Json(CreateTenantResponse {
            tenant_id,
            display,
            lei: lei_opt,
            p_lei: plei_opt,
            gleif: gleif_record,
            opencorporates: oc_record,
        }),
    ))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantSummary {
    pub tenant_id: Uuid,
    pub display: String,
    pub lei: Option<String>,
    pub p_lei: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[utoipa::path(
    get,
    path = "/v1/tenants",
    tag = "tenants",
    responses(
        (status = 200, description = "List of real (non-sandbox) tenants", body = Vec<TenantSummary>),
    )
)]
pub async fn list(State(state): State<AppState>) -> Result<Json<Vec<TenantSummary>>, TenantError> {
    // Default listing excludes sandboxes (per-user demo scratch tenants).
    // A dedicated admin endpoint can surface those when we need them.
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        Uuid,
        Option<String>,
        Option<String>,
        String,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT tenant_id, p_lei, v_lei, display, created_at
         FROM tenants
         WHERE is_sandbox = FALSE
         ORDER BY created_at DESC
         LIMIT 100",
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(
        rows.into_iter()
            .map(
                |(tenant_id, p_lei, v_lei, display, created_at)| TenantSummary {
                    tenant_id,
                    display,
                    lei: v_lei,
                    p_lei,
                    created_at,
                },
            )
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- validate_lei -----------------------------------------------------

    #[test]
    fn validate_lei_accepts_canonical_20_alphanumeric() {
        // Novartis AG's actual LEI.
        assert!(validate_lei("5493007HIVTX6SY6XD66").is_ok());
        // Lonza Group AG.
        assert!(validate_lei("549300EFW4H2TCZ71055").is_ok());
        // Clariant AG.
        assert!(validate_lei("529900VSEKBY7TMPP349").is_ok());
    }

    #[test]
    fn validate_lei_rejects_wrong_length() {
        assert!(validate_lei("").is_err());
        assert!(validate_lei("SHORT").is_err());
        assert!(validate_lei("5493007HIVTX6SY6XD6").is_err()); // 19 chars
        assert!(validate_lei("5493007HIVTX6SY6XD666").is_err()); // 21 chars
    }

    #[test]
    fn validate_lei_rejects_non_alphanumeric() {
        assert!(validate_lei("5493007HIVTX6SY6XD6!").is_err()); // ! at end
        assert!(validate_lei("5493007-IVTX6SY6XD66").is_err()); // hyphen
        assert!(validate_lei("5493007 IVTX6SY6XD66").is_err()); // space
        assert!(validate_lei("5493007HIVTX6SY6XD6_").is_err()); // underscore
    }

    // --- normalise_name ---------------------------------------------------

    #[test]
    fn normalise_strips_corporate_suffixes() {
        // Legal-name match after suffix normalisation: GLEIF vs OC can disagree
        // on trailing suffixes while naming the same entity.
        assert_eq!(normalise_name("Novartis AG"), normalise_name("NOVARTIS AG"));
        assert_eq!(
            normalise_name("Lonza Group AG"),
            normalise_name("LONZA GROUP AG")
        );
        assert_eq!(normalise_name("Clariant AG"), normalise_name("CLARIANT"));
        assert_eq!(normalise_name("Example Ltd."), normalise_name("EXAMPLE"));
        assert_eq!(normalise_name("Example GmbH"), normalise_name("EXAMPLE"));
    }

    #[test]
    fn normalise_strips_whitespace_and_punctuation() {
        // Whitespace, dots, commas — all stripped by the final alphanumeric
        // filter. Doesn't apply to suffix detection, which is string-exact
        // against a fixed list.
        assert_eq!(
            normalise_name("Example, Inc."),
            normalise_name("Example Inc")
        );
        assert_eq!(normalise_name("E.x.a.m.p.l.e"), normalise_name("Example"));
        // Extra space between tokens survives into the alphanumeric filter
        // (which strips it) — so these also compare equal:
        assert_eq!(
            normalise_name("Novartis   AG"),
            normalise_name("Novartis AG")
        );
    }

    #[test]
    fn normalise_is_case_insensitive_and_alphanumeric_only() {
        // After normalisation the result is uppercase and alphanumeric-only.
        let norm = normalise_name("Novartis AG");
        assert!(!norm.is_empty());
        assert!(norm.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(norm, norm.to_uppercase());
    }

    #[test]
    fn normalise_empty_or_whitespace_input_is_empty_output() {
        assert_eq!(normalise_name(""), "");
        assert_eq!(normalise_name("   "), "");
        assert_eq!(normalise_name(".,- "), "");
    }
}
