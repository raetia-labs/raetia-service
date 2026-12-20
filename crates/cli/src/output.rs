//! Output format — table (default) or JSON (--json).

use comfy_table::{presets::UTF8_FULL, ContentArrangement, Table};
use serde::Serialize;

#[derive(Debug, Clone, Copy)]
pub enum Format {
    Table,
    Json,
}

impl Format {
    pub fn from_flag(json: bool) -> Self {
        if json {
            Self::Json
        } else {
            Self::Table
        }
    }
}

pub fn emit<T: Serialize>(fmt: Format, value: &T) -> anyhow::Result<()> {
    match fmt {
        Format::Json => {
            println!("{}", serde_json::to_string_pretty(value)?);
        }
        Format::Table => {
            // For table mode the caller usually prints a Table directly; this
            // path is a fallback that pretty-prints the JSON so no caller ever
            // silently loses output.
            println!("{}", serde_json::to_string_pretty(value)?);
        }
    }
    Ok(())
}

pub fn table(headers: &[&str]) -> Table {
    let mut t = Table::new();
    t.load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(
            headers
                .iter()
                .copied()
                .map(String::from)
                .collect::<Vec<_>>(),
        );
    t
}

pub fn print_table(table: &Table) {
    println!("{}", table);
}
