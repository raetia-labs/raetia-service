//! Command-line surface.

use clap::{Args, Parser, Subcommand};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "raetiactl",
    version,
    about = "Command-line client for the Raetia trust-fabric service",
    propagate_version = true
)]
pub struct Cli {
    /// Base URL of the Raetia service (default: https://api.raetia.swiss).
    #[arg(long, global = true, env = "RAETIA_URL")]
    pub url: Option<String>,

    /// Write key for authenticated endpoints. Not required for `verify` or `lei`.
    #[arg(long, global = true, env = "RAETIA_WRITE_KEY", hide_env_values = true)]
    pub write_key: Option<String>,

    /// Config file path (default: ~/.raetiactl/config.toml).
    #[arg(long, global = true, env = "RAETIA_CONFIG")]
    pub config: Option<String>,

    /// Emit JSON instead of tables.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show or initialize ~/.raetiactl/config.toml.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Ping the service's /health endpoint.
    Health,
    /// Tenant management.
    #[command(subcommand)]
    Tenant(TenantCmd),
    /// Key management (custody via OpenBao).
    #[command(subcommand)]
    Key(KeyCmd),
    /// Sign a payload with a tenant key. Appends a provenance event.
    Sign(SignArgs),
    /// Verify a signature locally against a stored public key.
    Verify(VerifyArgs),
    /// Provenance-chain inspection.
    #[command(subcommand)]
    Events(EventsCmd),
    /// GLEIF LEI utilities.
    #[command(subcommand)]
    Lei(LeiCmd),
    /// Raetia Root CA operations (trust anchor discovery + chain verify).
    #[command(subcommand)]
    Ca(CaCmd),
}

// ---------- config ----------

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Print the effective configuration (write key masked).
    Show,
    /// Initialize ~/.raetiactl/config.toml interactively from the given values.
    Init {
        #[arg(long)]
        url: String,
        #[arg(long)]
        write_key: String,
    },
    /// Print the resolved config file path.
    Path,
}

// ---------- tenant ----------

#[derive(Debug, Subcommand)]
pub enum TenantCmd {
    /// Create a tenant bound to a LEI and/or a company registry entry.
    Create(TenantCreateArgs),
    /// List tenants (newest first).
    List,
}

#[derive(Debug, Args)]
pub struct TenantCreateArgs {
    /// Display name override. Defaults to the authoritative legal name.
    #[arg(long)]
    pub display: Option<String>,
    /// GLEIF LEI (20-char alphanumeric).
    #[arg(long)]
    pub lei: Option<String>,
    /// Jurisdiction code for OpenCorporates lookup (e.g. "ch", "ch_zh", "gb").
    #[arg(long, requires = "company_number")]
    pub jurisdiction: Option<String>,
    /// Company number as the jurisdiction's registry prints it.
    #[arg(long, requires = "jurisdiction")]
    pub company_number: Option<String>,
}

// ---------- key ----------

#[derive(Debug, Subcommand)]
pub enum KeyCmd {
    /// Create a key in OpenBao bound to a tenant.
    Create(KeyCreateArgs),
    /// List keys (optionally filtered by tenant).
    List {
        #[arg(long)]
        tenant: Option<Uuid>,
    },
    /// Fetch and inspect the X.509 certificate attached to a key.
    Cert(KeyCertArgs),
}

#[derive(Debug, Args)]
pub struct KeyCertArgs {
    /// Key UUID.
    pub key_id: Uuid,
    /// Print the raw PEM body on stdout instead of the inspection table.
    #[arg(long)]
    pub pem: bool,
}

#[derive(Debug, Args)]
pub struct KeyCreateArgs {
    #[arg(long)]
    pub tenant: Uuid,
    /// Key type. Only "ed25519" is supported in Phase A.
    #[arg(long, default_value = "ed25519")]
    pub kty: String,
    /// Purpose: "sign" | "wrap" | "attest". Phase A uses "sign".
    #[arg(long, default_value = "sign")]
    pub purpose: String,
}

// ---------- sign ----------

#[derive(Debug, Args)]
pub struct SignArgs {
    #[arg(long)]
    pub key: Uuid,
    /// Path to the payload file. Mutually exclusive with --payload-b64.
    #[arg(long, group = "payload", conflicts_with = "payload_b64")]
    pub payload_file: Option<String>,
    /// Base64-encoded payload (useful for scripting).
    #[arg(long, group = "payload", conflicts_with = "payload_file")]
    pub payload_b64: Option<String>,
    /// Free-form actor for the provenance event, e.g. "user:alice@customer".
    #[arg(long)]
    pub actor: Option<String>,
    /// Policy reference (name of the policy that permitted this sign).
    #[arg(long)]
    pub policy: Option<String>,
    /// Write the raw signature (base64) to this file instead of stdout.
    #[arg(long)]
    pub sig_out: Option<String>,
}

// ---------- verify ----------

#[derive(Debug, Args)]
pub struct VerifyArgs {
    #[arg(long)]
    pub key: Uuid,
    #[arg(long, conflicts_with = "payload_b64")]
    pub payload_file: Option<String>,
    #[arg(long, conflicts_with = "payload_file")]
    pub payload_b64: Option<String>,
    /// Signature file (base64). Mutually exclusive with --signature-b64.
    #[arg(long, conflicts_with = "signature_b64")]
    pub sig_file: Option<String>,
    #[arg(long, conflicts_with = "sig_file")]
    pub signature_b64: Option<String>,
}

// ---------- events ----------

#[derive(Debug, Subcommand)]
pub enum EventsCmd {
    /// List provenance events for a tenant.
    List {
        #[arg(long)]
        tenant: Uuid,
        /// Return only events with seq greater than this.
        #[arg(long)]
        from_seq: Option<i64>,
        #[arg(long, default_value_t = 200)]
        limit: i64,
    },
    /// Walk the hash chain and report any tamper.
    VerifyChain {
        #[arg(long)]
        tenant: Uuid,
    },
}

// ---------- lei ----------

#[derive(Debug, Subcommand)]
pub enum LeiCmd {
    /// Resolve an LEI against api.gleif.org (bypasses the service; no auth).
    Lookup { lei: String },
}

// ---------- ca ----------

#[derive(Debug, Subcommand)]
pub enum CaCmd {
    /// Fetch the Raetia Root CA from /.well-known/raetia-ca-root.pem and
    /// print its subject, issuer, serial, validity, and SHA-256 fingerprint.
    Show(CaShowArgs),
    /// Verify that a leaf X.509 certificate chains to the Raetia Root CA.
    Verify(CaVerifyArgs),
}

#[derive(Debug, Args)]
pub struct CaShowArgs {
    /// Print the raw PEM body on stdout instead of the inspection table.
    #[arg(long)]
    pub pem: bool,
}

#[derive(Debug, Args)]
pub struct CaVerifyArgs {
    /// Path to the leaf certificate PEM to verify.
    #[arg(long)]
    pub cert_file: String,
    /// Path to the Raetia Root CA PEM. When omitted, the CA is fetched from
    /// `/.well-known/raetia-ca-root.pem` on the configured service URL.
    #[arg(long)]
    pub ca_file: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// Clap's debug_assert walks the command tree and panics on malformed
    /// definitions: duplicate flags, broken `requires`/`conflicts_with`
    /// references, bad default values, subcommand name collisions, etc.
    /// One test per subcommand group would be no better coverage than
    /// walking the root once.
    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// Spot-check that help renders for every top-level and every
    /// nested subcommand — a help-render panic is a common symptom of
    /// a malformed derive attribute that debug_assert doesn't catch.
    #[test]
    fn help_renders_for_every_subcommand() {
        fn walk(cmd: &mut clap::Command) {
            // force help generation
            let _ = cmd.render_help();
            for sub in cmd.get_subcommands_mut() {
                walk(sub);
            }
        }
        let mut root = Cli::command();
        walk(&mut root);
    }
}
