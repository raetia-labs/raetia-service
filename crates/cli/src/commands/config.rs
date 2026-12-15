use anyhow::Result;
use serde_json::json;

use crate::cli::ConfigCmd;
use crate::config::{self, Config, FileConfig};
use crate::output::{self, Format};

pub async fn run(cmd: ConfigCmd, cfg: &Config, out: Format) -> Result<()> {
    match cmd {
        ConfigCmd::Path => {
            println!("{}", cfg.config_path.display());
            Ok(())
        }
        ConfigCmd::Show => {
            let masked_key = cfg.write_key.as_deref().map(config::mask);
            let value = json!({
                "config_path": cfg.config_path.to_string_lossy(),
                "url": cfg.url,
                "write_key": masked_key,
            });
            output::emit(out, &value)
        }
        ConfigCmd::Init { url, write_key } => {
            let fc = FileConfig {
                url: Some(url),
                write_key: Some(write_key),
            };
            config::write(&cfg.config_path, &fc)?;
            println!("wrote {}", cfg.config_path.display());
            Ok(())
        }
    }
}
