//! GLEIF LEI lookup — hits api.gleif.org directly, no Raetia service involved.
//! Useful for a demo "who is this LEI" sanity check.

use anyhow::{anyhow, Context, Result};
use serde_json::Value;

use crate::cli::LeiCmd;
use crate::output::{self, Format};

const GLEIF_BASE: &str = "https://api.gleif.org/api/v1/lei-records";

pub async fn run(cmd: LeiCmd, out: Format) -> Result<()> {
    match cmd {
        LeiCmd::Lookup { lei } => lookup(&lei, out).await,
    }
}

async fn lookup(lei: &str, out: Format) -> Result<()> {
    let lei = lei.trim();
    if lei.len() != 20 || !lei.chars().all(|c| c.is_ascii_alphanumeric()) {
        anyhow::bail!("LEI must be 20 alphanumeric characters");
    }

    let http = reqwest::Client::builder()
        .user_agent(concat!("raetiactl/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let resp = http
        .get(format!("{}/{}", GLEIF_BASE, lei))
        .header("Accept", "application/vnd.api+json")
        .send()
        .await
        .context("calling api.gleif.org")?;
    let status = resp.status();
    let body = resp.text().await?;
    if status.as_u16() == 404 {
        return Err(anyhow!("LEI {} not found", lei));
    }
    if !status.is_success() {
        return Err(anyhow!("gleif {} — {}", status.as_u16(), body));
    }

    let v: Value = serde_json::from_str(&body).context("decoding gleif response")?;
    let attrs = v
        .get("data")
        .and_then(|d| d.get("attributes"))
        .ok_or_else(|| anyhow!("unexpected gleif payload shape"))?;

    match out {
        Format::Json => output::emit(out, attrs)?,
        Format::Table => {
            let mut t = output::table(&["field", "value"]);
            let entity = attrs.get("entity");
            let registration = attrs.get("registration");
            if let Some(e) = entity {
                t.add_row(vec!["legal_name".into(), string_of(&e["legalName"]["name"])]);
                t.add_row(vec!["jurisdiction".into(), string_of(&e["jurisdiction"])]);
                t.add_row(vec!["status".into(), string_of(&e["status"])]);
                if let Some(addr) = e.get("legalAddress") {
                    t.add_row(vec!["country".into(), string_of(&addr["country"])]);
                    t.add_row(vec!["city".into(), string_of(&addr["city"])]);
                }
            }
            if let Some(r) = registration {
                t.add_row(vec![
                    "registration_status".into(),
                    string_of(&r["status"]),
                ]);
                t.add_row(vec![
                    "last_update".into(),
                    string_of(&r["lastUpdateDate"]),
                ]);
                t.add_row(vec![
                    "next_renewal".into(),
                    string_of(&r["nextRenewalDate"]),
                ]);
            }
            t.add_row(vec!["lei".into(), lei.to_string()]);
            output::print_table(&t);
        }
    }
    Ok(())
}

fn string_of(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
