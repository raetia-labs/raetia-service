use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::cli::{KeyCertArgs, KeyCmd, KeyCreateArgs};
use crate::client::Client;
use crate::commands::ca as ca_cmd;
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
        KeyCmd::Cert(a) => cert(a, client, out).await,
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

/// `raetiactl key cert <key-id>` — fetch the single key row and inspect
/// its attached tenant X.509 cert. Delegates the parse + render to the
/// `ca` module's `inspect_cert` so the field layout stays identical
/// across `ca show` and `key cert`.
async fn cert(a: KeyCertArgs, client: &Client, out: Format) -> anyhow::Result<()> {
    use anyhow::{anyhow, Context};

    let path = format!("/v1/keys/{}", a.key_id);
    let resp: Value = client
        .get(&path)
        .await
        .with_context(|| format!("GET {}", path))?;

    let cert_pem = resp
        .get("cert_pem")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            anyhow!(
                "key {} has no cert attached (service may not have been able to issue one; check that the OpenBao PKI engine was reachable at key-creation time, then re-run POST /v1/keys to issue a fresh one)",
                a.key_id
            )
        })?;

    if a.pem {
        print!("{cert_pem}");
        return Ok(());
    }

    let info = ca_cmd::inspect_cert(cert_pem)?;
    ca_cmd::emit_cert_table(&info, &format!("key {}", a.key_id), out)
}
