//! Bearer / Basic registry authentication.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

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
///
/// `registry_url` is the registry request that returned the challenge; it is
/// used to reject TLS downgrades and to allow loopback/in-cluster realms when
/// the registry itself was reached at the same hostname.
pub(crate) fn fetch_bearer_token(
    agent: &ureq::Agent,
    registry_url: &str,
    challenge: &HashMap<String, String>,
    basic: Option<&(String, String)>,
) -> Result<String, RegistryError> {
    let realm = challenge
        .get("realm")
        .ok_or_else(|| RegistryError::Msg("www-authenticate missing realm".into()))?;
    validate_realm(realm, registry_url)?;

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

    // Do not follow redirects: a 30x Location would skip validate_realm.
    let mut req = agent.get(&url).config().max_redirects(0).build();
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

/// Reject bearer `realm` URLs that would SSRF or strip TLS.
///
/// Mirrors the oras-go / distribution-client policy:
/// - scheme must be `http` or `https`
/// - `http` is refused when the registry was contacted over `https`
/// - loopback, link-local (incl. IMDS), unspecified, and known cloud-metadata
///   addresses are refused unless the realm hostname matches the registry
/// - `localhost` / `*.localhost` names are treated like loopback
/// - cross-host public DNS names stay allowed (Docker Hub
///   `registry-1.docker.io` → `auth.docker.io`)
///
/// RFC 1918 is not blocked by default so split-host internal registries
/// (e.g. GitLab registry + separate token host) keep working.
fn validate_realm(realm: &str, registry_url: &str) -> Result<(), RegistryError> {
    let realm_uri: ureq::http::Uri = realm
        .parse()
        .map_err(|e| RegistryError::Msg(format!("invalid bearer realm `{realm}`: {e}")))?;
    let registry_uri: ureq::http::Uri = registry_url
        .parse()
        .map_err(|e| RegistryError::Msg(format!("invalid registry url `{registry_url}`: {e}")))?;

    let realm_scheme = realm_uri.scheme_str().unwrap_or("");
    match realm_scheme {
        "https" => {}
        "http" => {
            if registry_uri.scheme_str() == Some("https") {
                return Err(RegistryError::Msg(format!(
                    "bearer realm `{realm}` uses http but the registry was contacted over https"
                )));
            }
        }
        other => {
            return Err(RegistryError::Msg(format!(
                "bearer realm `{realm}` uses unsupported scheme `{other}`"
            )));
        }
    }

    let Some(realm_host) = realm_uri.host().filter(|h| !h.is_empty()) else {
        return Err(RegistryError::Msg(format!(
            "bearer realm `{realm}` has no host"
        )));
    };

    if same_hostname(realm_host, registry_uri.host().unwrap_or("")) {
        return Ok(());
    }

    if is_localhost_name(realm_host) {
        return Err(RegistryError::Msg(format!(
            "bearer realm host `{realm_host}` is loopback"
        )));
    }

    let host_for_ip = realm_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(realm_host);
    if let Ok(ip) = host_for_ip.parse::<IpAddr>() {
        if let Some(reason) = blocked_address_reason(ip) {
            return Err(RegistryError::Msg(format!(
                "bearer realm host `{realm_host}` is {reason}"
            )));
        }
        return Ok(());
    }

    // Resolve DNS names and reject if any record is blocked. Lookup failure
    // is allowed: behind an HTTP proxy the client may be unable to resolve
    // names the proxy can, and a bogus name fails at dial time.
    if let Ok(addrs) = (realm_host, 0u16).to_socket_addrs() {
        for addr in addrs {
            if let Some(reason) = blocked_address_reason(socket_ip(addr)) {
                return Err(RegistryError::Msg(format!(
                    "bearer realm host `{realm_host}` resolves to a {reason} address"
                )));
            }
        }
    }
    Ok(())
}

fn same_hostname(a: &str, b: &str) -> bool {
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

fn is_localhost_name(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("localhost"))
}

fn socket_ip(addr: SocketAddr) -> IpAddr {
    match addr {
        SocketAddr::V4(v4) => IpAddr::V4(*v4.ip()),
        SocketAddr::V6(v6) => IpAddr::V6(*v6.ip()),
    }
}

/// Classify loopback / link-local / unspecified / known cloud-metadata
/// addresses (oras-go `DefaultBlockedRealmPrefixes`).
fn blocked_address_reason(ip: IpAddr) -> Option<&'static str> {
    let ip = unwrap_mapped(ip);
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return Some("loopback");
            }
            if v4.is_link_local() || v4.is_unspecified() {
                return Some("link-local or unspecified");
            }
            // 224.0.0.0/24 link-local multicast
            let octets = v4.octets();
            if octets[0] == 224 && octets[1] == 0 && octets[2] == 0 {
                return Some("link-local multicast");
            }
            // Cloud metadata outside 169.254/16
            if v4 == Ipv4Addr::new(100, 100, 100, 200) || v4 == Ipv4Addr::new(168, 63, 129, 16) {
                return Some("cloud metadata");
            }
            None
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return Some("loopback");
            }
            if v6.is_unicast_link_local() || v6.is_unspecified() {
                return Some("link-local or unspecified");
            }
            // ff02::/16 link-local multicast
            if v6.segments()[0] == 0xff02 {
                return Some("link-local multicast");
            }
            // AWS / GCP IPv6 metadata well-known addresses
            if v6 == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
                || v6 == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23)
                || v6 == Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)
            {
                return Some("cloud metadata");
            }
            None
        }
    }
}

fn unwrap_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            // NAT64 64:ff9b::/96
            let s = v6.segments();
            if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                return IpAddr::V4(Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    (s[6] & 0xff) as u8,
                    (s[7] >> 8) as u8,
                    (s[7] & 0xff) as u8,
                ));
            }
            // 6to4 2002::/16
            if s[0] == 0x2002 {
                let b = v6.octets();
                return IpAddr::V4(Ipv4Addr::new(b[2], b[3], b[4], b[5]));
            }
            IpAddr::V6(v6)
        }
        other => other,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_address_reason_covers_imds_and_loopback() {
        assert_eq!(
            blocked_address_reason(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            Some("loopback")
        );
        assert_eq!(
            blocked_address_reason(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
            Some("link-local or unspecified")
        );
        assert_eq!(
            blocked_address_reason(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Some("loopback")
        );
        assert_eq!(
            blocked_address_reason(IpAddr::V6(Ipv6Addr::new(
                0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x1
            ))),
            Some("loopback")
        );
    }

    #[test]
    fn public_cross_host_https_realm_is_allowed() {
        validate_realm(
            "https://auth.docker.io/token",
            "https://registry-1.docker.io/v2/",
        )
        .unwrap();
    }

    #[test]
    fn same_host_loopback_realm_is_allowed() {
        validate_realm("http://127.0.0.1:5000/auth", "http://127.0.0.1:5000/v2/").unwrap();
        validate_realm("http://localhost:5000/auth", "http://localhost:5000/v2/").unwrap();
    }

    #[test]
    fn rejects_tls_downgrade() {
        let err = validate_realm("http://auth.example/token", "https://registry.example/v2/")
            .unwrap_err();
        assert!(err.to_string().contains("uses http"), "{err}");
    }

    #[test]
    fn rejects_imds_and_loopback_ip_literals() {
        // https realms so the check is the address denylist, not TLS downgrade.
        for realm in [
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/token",
            "https://[::1]/token",
            "https://168.63.129.16/metadata",
        ] {
            match validate_realm(realm, "https://registry.example/v2/") {
                Err(err) => assert!(
                    err.to_string().contains("bearer realm"),
                    "realm {realm} -> {err}"
                ),
                Ok(()) => panic!("expected reject for {realm}"),
            }
        }
    }

    #[test]
    fn rejects_localhost_name_when_registry_differs() {
        let err =
            validate_realm("http://localhost/token", "http://registry.example/v2/").unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
    }

    #[test]
    fn rejects_unsupported_scheme() {
        let err =
            validate_realm("ftp://auth.example/token", "https://registry.example/v2/").unwrap_err();
        assert!(err.to_string().contains("unsupported scheme"), "{err}");
    }

    #[test]
    fn mapped_ipv6_loopback_is_blocked() {
        let err = validate_realm(
            "https://[::ffff:127.0.0.1]/token",
            "https://registry.example/v2/",
        )
        .unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
    }

    #[test]
    fn parse_www_authenticate_lowercases_keys() {
        let map = parse_www_authenticate(
            r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:lib/alpine:pull""#,
        );
        assert_eq!(
            map.get("realm").map(String::as_str),
            Some("https://auth.example/token")
        );
        assert_eq!(
            map.get("service").map(String::as_str),
            Some("registry.example")
        );
    }
}
