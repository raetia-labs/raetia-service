//! Hits the unauthenticated `/v1/verify-signature` endpoint — the one an
//! independent counterparty would call. Does NOT send the write key.

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::cli::VerifyArgs;
use crate::client::Client;
use crate::commands::sign::payload_from;
use crate::output::{self, Format};

#[derive(Debug, Serialize)]
struct Req {
    key_id: uuid::Uuid,
    payload_b64: String,
    signature_b64: String,
}

pub async fn run(a: VerifyArgs, client: &Client, out: Format) -> Result<()> {
    let payload_b64 = payload_from(a.payload_file.as_deref(), a.payload_b64.as_deref())?;
    let signature_b64 = signature_from(a.sig_file.as_deref(), a.signature_b64.as_deref())?;

    let req = Req {
        key_id: a.key,
        payload_b64,
        signature_b64,
    };
    let resp: Value = client.post("/v1/verify-signature", &req).await?;

    match out {
        Format::Json => output::emit(out, &resp)?,
        Format::Table => {
            let valid = resp.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
            println!("signature: {}", if valid { "VALID ✓" } else { "INVALID ✗" });
            let mut t = output::table(&["field", "value"]);
            for k in ["key_id", "tenant_id", "reason", "public_key_b64"] {
                if let Some(v) = resp.get(k) {
                    t.add_row(vec![k.to_string(), scalar(v)]);
                }
            }
            if let Some(a) = resp.get("tenant_authority") {
                for k in ["tenant_id", "legal_name", "lei", "p_lei"] {
                    if let Some(v) = a.get(k) {
                        t.add_row(vec![format!("authority.{}", k), scalar(v)]);
                    }
                }
            }
            output::print_table(&t);
        }
    }
    Ok(())
}

fn signature_from(file: Option<&str>, b64: Option<&str>) -> Result<String> {
    if let Some(path) = file {
        let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path))?;
        return Ok(s.trim().to_string());
    }
    if let Some(s) = b64 {
        return Ok(s.to_string());
    }
    anyhow::bail!("supply --sig-file or --signature-b64");
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
