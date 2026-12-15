use anyhow::Result;

use crate::client::Client;
use crate::output::Format;

pub async fn run(client: &Client, out: Format) -> Result<()> {
    let h: serde_json::Value = client.get("/health").await?;
    match out {
        Format::Json => println!("{}", serde_json::to_string_pretty(&h)?),
        Format::Table => {
            println!("endpoint: {}/health", client.base_url());
            println!("response: {}", serde_json::to_string(&h)?);
            println!("ok");
        }
    }
    Ok(())
}
