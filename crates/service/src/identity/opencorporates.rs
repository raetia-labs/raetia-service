//! OpenCorporates P-LEI binding client.
//!
//! OpenCorporates publishes public company-register records for ~200M legal
//! entities worldwide. Raetia derives a **P-LEI** from a company's official
//! jurisdiction + registration number — a parallel identifier for the ~99%
//! of registered entities that do not have an official GLEIF LEI.
//!
//! The record Raetia stores is the OpenCorporates projection; the P-LEI
//! string itself is deterministic from the company reference, so the same
//! entity always resolves to the same P-LEI.
//!
//! The public endpoint is rate-limited; set `OPENCORPORATES_API_KEY` to
//! lift limits for pilots.

use serde::{Deserialize, Serialize};
use std::time::Duration;

const OC_BASE: &str = "https://api.opencorporates.com/v0.4";

#[derive(Debug, thiserror::Error)]
pub enum OcError {
    #[error("company {jurisdiction}/{number} not found at OpenCorporates")]
    NotFound {
        jurisdiction: String,
        number: String,
    },
    #[error("OpenCorporates returned unexpected status {0}")]
    BadStatus(reqwest::StatusCode),
    #[error("OpenCorporates request failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("OpenCorporates record is not currently active (status: {0})")]
    NotActive(String),
    #[error("invalid company reference: {0}")]
    InvalidRef(&'static str),
}

/// Reference to a company in the OpenCorporates graph.
#[derive(Debug, Clone, Deserialize)]
pub struct CompanyRef {
    /// ISO 3166-2 jurisdiction (e.g. "ch", "ch_zh", "gb"). Lower-case per OC.
    pub jurisdiction: String,
    /// Registry company number (as the jurisdiction's registry prints it).
    pub company_number: String,
}

/// Projection of the OpenCorporates record Raetia cares about.
#[derive(Debug, Clone, Serialize)]
pub struct OcRecord {
    pub p_lei: String,
    pub company_number: String,
    pub jurisdiction_code: String,
    pub name: String,
    pub company_type: Option<String>,
    pub current_status: Option<String>,
    pub incorporation_date: Option<String>,
    pub inactive: bool,
    pub registry_url: Option<String>,
    pub opencorporates_url: Option<String>,
}

/// Deterministic P-LEI string derived from a company reference.
///
/// Format: `plei:<jurisdiction>:<company_number>`. Lowercased, whitespace
/// stripped. Same input → same P-LEI, stable across time.
pub fn derive_plei(r: &CompanyRef) -> String {
    let j = r.jurisdiction.trim().to_ascii_lowercase();
    let n = r.company_number.trim().replace(char::is_whitespace, "");
    format!("plei:{}:{}", j, n)
}

#[derive(Clone)]
pub struct OpenCorporatesClient {
    http: reqwest::Client,
    base: String,
    api_key: Option<String>,
}

impl OpenCorporatesClient {
    pub fn new(api_key: Option<String>) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("raetia-service/0.1 (+https://raetia.swiss)")
            .build()?;
        Ok(Self {
            http,
            base: OC_BASE.to_string(),
            api_key,
        })
    }

    /// Fetch and project a single company record; refuses inactive companies.
    pub async fn lookup(&self, r: &CompanyRef) -> Result<OcRecord, OcError> {
        if r.jurisdiction.trim().is_empty() {
            return Err(OcError::InvalidRef("jurisdiction is empty"));
        }
        if r.company_number.trim().is_empty() {
            return Err(OcError::InvalidRef("company_number is empty"));
        }

        let url = format!(
            "{}/companies/{}/{}",
            self.base,
            r.jurisdiction.trim().to_ascii_lowercase(),
            urlencoding::encode(r.company_number.trim())
        );

        let mut req = self.http.get(&url);
        if let Some(key) = &self.api_key {
            req = req.query(&[("api_token", key.as_str())]);
        }

        let resp = req.send().await?;
        match resp.status() {
            s if s.is_success() => {}
            reqwest::StatusCode::NOT_FOUND => {
                return Err(OcError::NotFound {
                    jurisdiction: r.jurisdiction.clone(),
                    number: r.company_number.clone(),
                });
            }
            s => return Err(OcError::BadStatus(s)),
        }

        let raw: RawEnvelope = resp.json().await?;
        let c = raw.results.company;

        let record = OcRecord {
            p_lei: derive_plei(r),
            company_number: c.company_number.clone(),
            jurisdiction_code: c.jurisdiction_code.clone(),
            name: c.name.clone(),
            company_type: c.company_type,
            current_status: c.current_status.clone(),
            incorporation_date: c.incorporation_date,
            inactive: c.inactive.unwrap_or(false),
            registry_url: c.registry_url,
            opencorporates_url: c.opencorporates_url,
        };

        if record.inactive {
            return Err(OcError::NotActive(
                record
                    .current_status
                    .clone()
                    .unwrap_or_else(|| "inactive".to_string()),
            ));
        }

        Ok(record)
    }
}

// --- Raw deserialization ---

#[derive(Deserialize)]
struct RawEnvelope {
    results: RawResults,
}

#[derive(Deserialize)]
struct RawResults {
    company: RawCompany,
}

#[derive(Deserialize)]
struct RawCompany {
    name: String,
    company_number: String,
    jurisdiction_code: String,
    company_type: Option<String>,
    current_status: Option<String>,
    incorporation_date: Option<String>,
    inactive: Option<bool>,
    registry_url: Option<String>,
    opencorporates_url: Option<String>,
}
