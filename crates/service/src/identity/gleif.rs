//! GLEIF public LEI lookup client.
//!
//! Hits the authoritative GLEIF Level 1 API at
//! `https://api.gleif.org/api/v1/lei-records/<lei>` and returns a minimal
//! projection of the record for tenant binding.
//!
//! This is the public free API — no credentials required, rate-limited at
//! the IP level. Fine for Phase A demo volumes.

use serde::{Deserialize, Serialize};
use std::time::Duration;

const GLEIF_BASE: &str = "https://api.gleif.org/api/v1";

#[derive(Debug, thiserror::Error)]
pub enum GleifError {
    #[error("LEI {0} not found at GLEIF")]
    NotFound(String),
    #[error("GLEIF returned unexpected status {0}")]
    BadStatus(reqwest::StatusCode),
    #[error("GLEIF request failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("GLEIF registration status is {0}; expected ISSUED")]
    NotIssued(String),
    #[error("GLEIF response missing field: {0}")]
    MissingField(&'static str),
}

/// Projection of the GLEIF LEI record Raetia cares about.
#[derive(Debug, Clone, Serialize)]
pub struct GleifRecord {
    pub lei: String,
    pub legal_name: String,
    pub registration_status: String, // "ISSUED", "LAPSED", "ANNULLED", etc.
    pub jurisdiction: String,        // ISO 3166-2 (e.g. "CH-ZH")
    pub country: String,             // ISO 3166-1 alpha-2
    pub last_update: Option<chrono::DateTime<chrono::Utc>>,
    pub next_renewal: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Clone)]
pub struct GleifClient {
    http: reqwest::Client,
    base: String,
}

impl GleifClient {
    pub fn new() -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("raetia-service/0.1 (+https://raetia.swiss)")
            .build()?;
        Ok(Self {
            http,
            base: GLEIF_BASE.to_string(),
        })
    }

    /// Fetch and project a single LEI record.
    pub async fn lookup(&self, lei: &str) -> Result<GleifRecord, GleifError> {
        let url = format!("{}/lei-records/{}", self.base, lei);
        let resp = self.http.get(&url).send().await?;

        match resp.status() {
            s if s.is_success() => {}
            reqwest::StatusCode::NOT_FOUND => return Err(GleifError::NotFound(lei.to_string())),
            s => return Err(GleifError::BadStatus(s)),
        }

        let raw: RawEnvelope = resp.json().await?;
        let a = raw.data.attributes;

        let record = GleifRecord {
            lei: a.lei,
            legal_name: a
                .entity
                .legal_name
                .map(|n| n.name)
                .ok_or(GleifError::MissingField("entity.legalName"))?,
            registration_status: a.registration.status.clone(),
            jurisdiction: a.entity.jurisdiction.unwrap_or_default(),
            country: a
                .entity
                .legal_address
                .map(|addr| addr.country)
                .unwrap_or_default(),
            last_update: a.registration.last_update_date,
            next_renewal: a.registration.next_renewal_date,
        };

        if record.registration_status != "ISSUED" {
            return Err(GleifError::NotIssued(record.registration_status));
        }

        Ok(record)
    }
}

// --- Raw deserialization of GLEIF's JSON:API envelope ---

#[derive(Deserialize)]
struct RawEnvelope {
    data: RawData,
}

#[derive(Deserialize)]
struct RawData {
    attributes: RawAttrs,
}

#[derive(Deserialize)]
struct RawAttrs {
    lei: String,
    entity: RawEntity,
    registration: RawRegistration,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEntity {
    legal_name: Option<RawLegalName>,
    legal_address: Option<RawLegalAddress>,
    jurisdiction: Option<String>,
}

#[derive(Deserialize)]
struct RawLegalName {
    name: String,
}

#[derive(Deserialize)]
struct RawLegalAddress {
    country: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRegistration {
    status: String,
    last_update_date: Option<chrono::DateTime<chrono::Utc>>,
    next_renewal_date: Option<chrono::DateTime<chrono::Utc>>,
}
