//! Bearer / Basic registry authentication.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;

use crate::error::RegistryError;

#[derive(Clone, Debug, Default)]
pub struct AuthConfig {
    /// Optional static basic auth (username, password).
    pub basic: Option<(String, String)>,
}

/// Token endpoint reply; registries use either key.
#[derive(Debug, Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

/// Parameters of a `WWW-Authenticate: Bearer k="v",…` challenge, keys
/// lowercased.
pub(crate) fn parse_www_authenticate(header: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let header = header.trim();
    let rest = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .unwrap_or(header);
    for part in rest.split(',') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            let v = v.trim().trim_matches('"');
            out.insert(k.trim().to_ascii_lowercase(), v.to_string());
        }
    }
    out
}

/// Ask the challenge's `realm` for a bearer token for its `service` and
/// `scope`, sending the basic credentials when there are any.
pub(crate) fn fetch_bearer_token(
    agent: &ureq::Agent,
    challenge: &HashMap<String, String>,
    basic: Option<&(String, String)>,
) -> Result<String, RegistryError> {
    let realm = challenge
        .get("realm")
        .ok_or_else(|| RegistryError::Msg("www-authenticate missing realm".into()))?;
    let mut url = realm.clone();
    let mut first = !url.contains('?');
    for key in ["service", "scope"] {
        if let Some(v) = challenge.get(key) {
            url.push(if first { '?' } else { '&' });
            first = false;
            url.push_str(key);
            url.push('=');
            url.push_str(&percent_encode(v));
        }
    }

    let mut req = agent.get(&url);
    if let Some((user, pass)) = basic {
        req = req.header("Authorization", basic_header(user, pass));
    }
    let resp = req.call().map_err(RegistryError::from_ureq)?;
    let body: TokenResponse = RegistryError::check_status(resp)?
        .body_mut()
        .read_json()
        .map_err(|e| RegistryError::Msg(e.to_string()))?;
    body.token
        .or(body.access_token)
        .ok_or_else(|| RegistryError::Msg("token endpoint returned no token".into()))
}

/// Percent-encode a query value, leaving the unreserved characters plus `:`
/// and `/` (common in `scope`) as they are.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' | b'/' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(char::from(b"0123456789ABCDEF"[(b >> 4) as usize]));
                out.push(char::from(b"0123456789ABCDEF"[(b & 0xf) as usize]));
            }
        }
    }
    out
}

pub(crate) fn basic_header(user: &str, pass: &str) -> String {
    format!("Basic {}", B64.encode(format!("{user}:{pass}")))
}
