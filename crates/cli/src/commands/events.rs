use anyhow::Result;
use serde_json::Value;

use crate::cli::EventsCmd;
use crate::client::Client;
use crate::output::{self, Format};

pub async fn run(cmd: EventsCmd, client: &Client, out: Format) -> Result<()> {
    match cmd {
        EventsCmd::List {
            tenant,
            from_seq,
            limit,
        } => list(tenant, from_seq, limit, client, out).await,
        EventsCmd::VerifyChain { tenant } => verify_chain(tenant, client, out).await,
    }
}

async fn list(
    tenant: uuid::Uuid,
    from_seq: Option<i64>,
    limit: i64,
    client: &Client,
    out: Format,
) -> Result<()> {
    let mut qs = format!("tenant_id={}&limit={}", tenant, limit);
    if let Some(f) = from_seq {
        qs.push_str(&format!("&from_seq={}", f));
    }
    let rows: Vec<Value> = client.get_auth(&format!("/v1/events?{}", qs)).await?;

    match out {
        Format::Json => output::emit(out, &rows)?,
        Format::Table => {
            let mut t = output::table(&[
                "seq",
                "time",
                "actor",
                "action",
                "object",
                "result",
                "hash (short)",
            ]);
            for row in &rows {
                t.add_row(vec![
                    scalar(&row["seq"]),
                    scalar(&row["time"]),
                    scalar(&row["actor"]),
                    scalar(&row["action"]),
                    scalar(&row["object"]),
                    scalar(&row["result"]),
                    short_hash(&row["hash_hex"]),
                ]);
            }
            output::print_table(&t);
        }
    }
    Ok(())
}

async fn verify_chain(tenant: uuid::Uuid, client: &Client, out: Format) -> Result<()> {
    let resp: Value = client
        .get_auth(&format!("/v1/verify?tenant_id={}", tenant))
        .await?;

    match out {
        Format::Json => output::emit(out, &resp)?,
        Format::Table => {
            let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            println!(
                "chain for tenant {}: {}",
                tenant,
                if ok { "INTACT ✓" } else { "TAMPERED ✗" }
            );
            let mut t = output::table(&["field", "value"]);
            for k in [
                "ok",
                "last_seq",
                "last_hash_hex",
                "tampered_at_seq",
                "reason",
            ] {
                if let Some(v) = resp.get(k) {
                    t.add_row(vec![k.to_string(), scalar(v)]);
                }
            }
            output::print_table(&t);
        }
    }
    Ok(())
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn short_hash(v: &Value) -> String {
    match v.as_str() {
        Some(s) if s.len() > 12 => format!("{}…", &s[..12]),
        Some(s) => s.into(),
        None => "-".into(),
    }
}
