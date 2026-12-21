//! Thin reqwest wrapper. Injects X-Raetia-Key where present and gives us
//! JSON-decoded responses with useful error messages.

use anyhow::{anyhow, Context, Result};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Duration;

use crate::config::Config;

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    cfg: Config,
}

impl Client {
    pub fn new(cfg: Config) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("raetiactl/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { http, cfg })
    }

    pub fn base_url(&self) -> &str {
        &self.cfg.url
    }

    fn url(&self, path: &str) -> String {
        let base = self.cfg.url.trim_end_matches('/');
        format!("{}{}", base, path)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
        require_auth: bool,
    ) -> Result<T> {
        let mut req = self.http.request(method.clone(), self.url(path));
        if require_auth {
            let key = self
                .cfg
                .write_key
                .as_deref()
                .ok_or_else(|| anyhow!("this command needs a write key — set RAETIA_WRITE_KEY or `raetiactl config init`"))?;
            req = req.header("X-Raetia-Key", key);
        }
        if let Some(b) = body {
            req = req.json(b);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("{} {}", method, path))?;
        let status = resp.status();
        let text = resp.text().await.context("reading response body")?;

        if !status.is_success() {
            return Err(error_from(status, &text, path));
        }
        if text.is_empty() {
            return serde_json::from_str("null").context("empty response but a value was expected");
        }
        serde_json::from_str(&text)
            .with_context(|| format!("decoding response from {}: {}", path, truncate(&text, 200)))
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send::<T>(Method::GET, path, None::<&()>, false).await
    }

    /// GET a path and return the raw response body as text. Used for
    /// endpoints that don't return JSON — notably
    /// `/.well-known/raetia-ca-root.pem`.
    pub async fn get_text(&self, path: &str) -> Result<String> {
        let resp = self
            .http
            .get(self.url(path))
            .send()
            .await
            .with_context(|| format!("GET {}", path))?;
        let status = resp.status();
        let text = resp.text().await.context("reading response body")?;
        if !status.is_success() {
            return Err(error_from(status, &text, path));
        }
        Ok(text)
    }

    pub async fn get_auth<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send::<T>(Method::GET, path, None::<&()>, true).await
    }

    pub async fn post_auth<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send::<T>(Method::POST, path, Some(body), true).await
    }

    pub async fn post<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T> {
        self.send::<T>(Method::POST, path, Some(body), false).await
    }
}

fn error_from(status: StatusCode, body: &str, path: &str) -> anyhow::Error {
    // Try to pull {"error": "..."} out; fall back to raw body.
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(msg) = v.get("error").and_then(|e| e.as_str()) {
            return anyhow!("{} {} — {}", status.as_u16(), path, msg);
        }
    }
    anyhow!("{} {} — {}", status.as_u16(), path, truncate(body, 200))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}
