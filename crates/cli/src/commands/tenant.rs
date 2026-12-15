use anyhow::{bail, Result};
use serde::Serialize;
use serde_json::Value;

use crate::cli::{TenantCmd, TenantCreateArgs};
use crate::client::Client;
use crate::output::{self, Format};

#[derive(Debug, Serialize)]
struct CreateReq<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    lei: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    company_ref: Option<CompanyRef<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct CompanyRef<'a> {
    jurisdiction: &'a str,
    company_number: &'a str,
}

pub async fn run(cmd: TenantCmd, client: &Client, out: Format) -> Result<()> {
    match cmd {
        TenantCmd::Create(a) => create(a, client, out).await,
        TenantCmd::List => list(client, out).await,
    }
}

async fn create(a: TenantCreateArgs, client: &Client, out: Format) -> Result<()> {
    if a.lei.is_none() && a.jurisdiction.is_none() {
        bail!("supply --lei and/or --jurisdiction + --company-number");
    }
    let company_ref = match (&a.jurisdiction, &a.company_number) {
        (Some(j), Some(n)) => Some(CompanyRef {
            jurisdiction: j,
            company_number: n,
        }),
        _ => None,
    };
    let req = CreateReq {
        lei: a.lei.as_deref(),
        company_ref,
        display: a.display.as_deref(),
    };
    let resp: Value = client.post_auth("/v1/tenants", &req).await?;

    match out {
        Format::Json => output::emit(out, &resp)?,
        Format::Table => {
            let mut t = output::table(&["field", "value"]);
            if let Some(obj) = resp.as_object() {
                for key in [
                    "tenant_id",
                    "display",
                    "lei",
                    "p_lei",
                ] {
                    if let Some(v) = obj.get(key) {
                        t.add_row(vec![key.to_string(), scalar(v)]);
                    }
                }
                if let Some(g) = obj.get("gleif") {
                    t.add_row(vec!["gleif.legal_name".into(), scalar(&g["legal_name"])]);
                    t.add_row(vec!["gleif.status".into(), scalar(&g["registration_status"])]);
                }
                if let Some(o) = obj.get("opencorporates") {
                    t.add_row(vec!["oc.legal_name".into(), scalar(&o["legal_name"])]);
                    t.add_row(vec!["oc.jurisdiction".into(), scalar(&o["jurisdiction"])]);
                }
            }
            output::print_table(&t);
        }
    }
    Ok(())
}

async fn list(client: &Client, out: Format) -> Result<()> {
    let rows: Vec<Value> = client.get_auth("/v1/tenants").await?;

    match out {
        Format::Json => output::emit(out, &rows)?,
        Format::Table => {
            let mut t = output::table(&["tenant_id", "display", "lei", "p_lei", "created_at"]);
            for row in &rows {
                t.add_row(vec![
                    scalar(&row["tenant_id"]),
                    scalar(&row["display"]),
                    scalar(&row["lei"]),
                    scalar(&row["p_lei"]),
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
