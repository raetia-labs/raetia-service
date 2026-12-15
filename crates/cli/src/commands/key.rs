use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::cli::{KeyCmd, KeyCreateArgs};
use crate::client::Client;
use crate::output::{self, Format};

#[derive(Debug, Serialize)]
struct CreateReq<'a> {
    tenant_id: uuid::Uuid,
    kty: &'a str,
    purpose: &'a str,
}

pub async fn run(cmd: KeyCmd, client: &Client, out: Format) -> Result<()> {
    match cmd {
        KeyCmd::Create(a) => create(a, client, out).await,
        KeyCmd::List { tenant } => list(tenant, client, out).await,
    }
}

async fn create(a: KeyCreateArgs, client: &Client, out: Format) -> Result<()> {
    let req = CreateReq {
        tenant_id: a.tenant,
        kty: &a.kty,
        purpose: &a.purpose,
    };
    let resp: Value = client.post_auth("/v1/keys", &req).await?;

    match out {
        Format::Json => output::emit(out, &resp)?,
        Format::Table => {
            let mut t = output::table(&["field", "value"]);
            for k in [
                "key_id",
                "tenant_id",
                "kty",
                "purpose",
                "status",
                "openbao_ref",
                "public_key_b64",
                "version",
                "created_at",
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

async fn list(tenant: Option<uuid::Uuid>, client: &Client, out: Format) -> Result<()> {
    let path = match tenant {
        Some(t) => format!("/v1/keys?tenant_id={}", t),
        None => "/v1/keys".to_string(),
    };
    let rows: Vec<Value> = client.get_auth(&path).await?;

    match out {
        Format::Json => output::emit(out, &rows)?,
        Format::Table => {
            let mut t = output::table(&[
                "key_id",
                "tenant_id",
                "kty",
                "purpose",
                "status",
                "openbao_ref",
                "created_at",
            ]);
            for row in &rows {
                t.add_row(vec![
                    scalar(&row["key_id"]),
                    scalar(&row["tenant_id"]),
                    scalar(&row["kty"]),
                    scalar(&row["purpose"]),
                    scalar(&row["status"]),
                    scalar(&row["openbao_ref"]),
                    scalar(&row["created_at"]),
                ]);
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
