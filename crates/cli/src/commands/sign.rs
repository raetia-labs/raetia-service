use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Serialize;
use serde_json::Value;

use crate::cli::SignArgs;
use crate::client::Client;
use crate::output::{self, Format};

#[derive(Debug, Serialize)]
struct Req<'a> {
    key_id: uuid::Uuid,
    payload_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a str>,
}

pub async fn run(a: SignArgs, client: &Client, out: Format) -> Result<()> {
    let payload_b64 = payload_from(a.payload_file.as_deref(), a.payload_b64.as_deref())?;

    let req = Req {
        key_id: a.key,
        payload_b64,
        actor: a.actor.as_deref(),
        policy: a.policy.as_deref(),
    };
    let resp: Value = client.post_auth("/v1/sign", &req).await?;

    // Write the detached signature out if the caller asked.
    if let Some(path) = &a.sig_out {
        if let Some(sig) = resp.get("signature_b64").and_then(|v| v.as_str()) {
            std::fs::write(path, sig).with_context(|| format!("writing {}", path))?;
            eprintln!("signature written to {}", path);
        }
    }

    match out {
        Format::Json => output::emit(out, &resp)?,
        Format::Table => {
            let mut t = output::table(&["field", "value"]);
            for k in ["key_id", "tenant_id", "signature_b64"] {
                if let Some(v) = resp.get(k) {
                    t.add_row(vec![k.to_string(), scalar(v)]);
                }
            }
            if let Some(ev) = resp.get("event") {
                for k in [
                    "seq",
                    "actor",
                    "authority",
                    "action",
                    "object",
                    "time",
                    "key_ref",
                    "policy",
                    "result",
                    "prev_hash_hex",
                    "hash_hex",
                ] {
                    if let Some(v) = ev.get(k) {
                        t.add_row(vec![format!("event.{}", k), scalar(v)]);
                    }
                }
            }
            output::print_table(&t);
        }
    }
    Ok(())
}

pub(crate) fn payload_from(file: Option<&str>, b64: Option<&str>) -> Result<String> {
    if let Some(path) = file {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path))?;
        return Ok(B64.encode(bytes));
    }
    if let Some(s) = b64 {
        // Validate it round-trips as base64; let the server be the ground truth.
        B64.decode(s).context("--payload-b64 is not valid base64")?;
        return Ok(s.to_string());
    }
    anyhow::bail!("supply --payload-file or --payload-b64");
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
