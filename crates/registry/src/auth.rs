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
/// `scope`. Basic credentials are sent only when the realm host is the
/// registry host (or the same loopback identity) or under the registry's
/// approximate registrable domain — so Docker Hub
/// (`registry-1.docker.io` → `auth.docker.io`) keeps working, while a
/// challenge pointing at an unrelated public host does not receive the
/// password.
///
/// `registry_url` is the registry request that returned the challenge.
pub(crate) fn fetch_bearer_token(
    agent: &ureq::Agent,
    registry_url: &str,
    challenge: &HashMap<String, String>,
    basic: Option<&(String, String)>,
) -> Result<String, RegistryError> {
    let realm = challenge
        .get("realm")
        .ok_or_else(|| RegistryError::Msg("www-authenticate missing realm".into()))?;
    validate_outbound_url(realm, registry_url)?;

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

    // Do not follow redirects: a 30x Location would skip validate_outbound_url.
    let mut req = agent.get(&url).config().max_redirects(0).build();
    if let Some((user, pass)) = basic {
        let realm_host = uri_host_owned(realm).unwrap_or_default();
        let registry_host = uri_host_owned(registry_url).unwrap_or_default();
        if may_send_basic_auth(&realm_host, &registry_host) {
            req = req.header("Authorization", basic_header(user, pass));
        }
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

/// Reject an outbound URL (bearer realm or redirect `Location`) that would
/// SSRF or strip TLS relative to `reference_url` (the user-chosen registry
/// request).
///
/// Policy (oras-go / distribution-client shaped):
/// - scheme must be `http` or `https`
/// - `http` is refused when the reference was `https` (TLS downgrade)
/// - loopback, link-local (incl. IMDS), unspecified, and known cloud-metadata
///   addresses are refused unless the destination hostname is the same
///   loopback identity as the reference
/// - `localhost` / `*.localhost` names are treated like loopback
/// - cross-host public DNS names stay allowed (CDN blob redirects,
///   `auth.docker.io`)
///
/// RFC 1918 is not blocked by default so split-host internal registries keep
/// working.
pub(crate) fn validate_outbound_url(
    destination: &str,
    reference_url: &str,
) -> Result<(), RegistryError> {
    let dest_uri: ureq::http::Uri = destination
        .parse()
        .map_err(|e| RegistryError::Msg(format!("invalid outbound url `{destination}`: {e}")))?;
    let reference_uri: ureq::http::Uri = reference_url
        .parse()
        .map_err(|e| RegistryError::Msg(format!("invalid reference url `{reference_url}`: {e}")))?;

    let dest_scheme = dest_uri.scheme_str().unwrap_or("");
    match dest_scheme {
        "https" => {}
        "http" => {
            if reference_uri.scheme_str() == Some("https") {
                return Err(RegistryError::Msg(format!(
                    "outbound url `{destination}` uses http but the registry was contacted over https"
                )));
            }
        }
        other => {
            return Err(RegistryError::Msg(format!(
                "outbound url `{destination}` uses unsupported scheme `{other}`"
            )));
        }
    }

    let Some(dest_host) = dest_uri.host().filter(|h| !h.is_empty()) else {
        return Err(RegistryError::Msg(format!(
            "outbound url `{destination}` has no host"
        )));
    };
    let reference_host = reference_uri.host().unwrap_or("");

    // Same host, or both loopback identities (localhost ↔ 127.0.0.1 / ::1).
    if same_hostname(dest_host, reference_host) {
        return Ok(());
    }

    if is_localhost_name(strip_brackets(dest_host)) {
        return Err(RegistryError::Msg(format!(
            "outbound host `{dest_host}` is loopback"
        )));
    }

    let host_for_ip = strip_brackets(dest_host);
    if let Ok(ip) = host_for_ip.parse::<IpAddr>() {
        if let Some(reason) = blocked_address_reason(ip) {
            return Err(RegistryError::Msg(format!(
                "outbound host `{dest_host}` is {reason}"
            )));
        }
        return Ok(());
    }

    // Resolve twice and require a stable answer so a flapping resolver cannot
    // pass a public A record here and dial a blocked address a moment later
    // (narrows the DNS-rebinding window; dial-time pinning is still absent).
    let first = resolve_host_addrs(dest_host)?;
    let second = resolve_host_addrs(dest_host)?;
    if first != second {
        return Err(RegistryError::Msg(format!(
            "outbound host `{dest_host}` resolved inconsistently"
        )));
    }
    for ip in first {
        if let Some(reason) = blocked_address_reason(ip) {
            return Err(RegistryError::Msg(format!(
                "outbound host `{dest_host}` resolves to a {reason} address"
            )));
        }
    }
    Ok(())
}

/// Resolve `Location` against the current request URL (absolute, protocol-
/// relative, or absolute-path).
pub(crate) fn resolve_redirect_location(
    current_url: &str,
    location: &str,
) -> Result<String, RegistryError> {
    let location = location.trim();
    if location.is_empty() {
        return Err(RegistryError::Msg("redirect with empty Location".into()));
    }
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }

    let current: ureq::http::Uri = current_url
        .parse()
        .map_err(|e| RegistryError::Msg(format!("invalid current url `{current_url}`: {e}")))?;
    let scheme = current
        .scheme_str()
        .ok_or_else(|| RegistryError::Msg(format!("current url `{current_url}` has no scheme")))?;
    let authority = current
        .authority()
        .map(|a| a.as_str())
        .ok_or_else(|| RegistryError::Msg(format!("current url `{current_url}` has no host")))?;

    if location.starts_with("//") {
        return Ok(format!("{scheme}:{location}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{location}"));
    }

    // Path-relative: append to the current directory of the path.
    let path = current.path();
    let base = match path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir,
        _ => "",
    };
    Ok(format!("{scheme}://{authority}{base}/{location}"))
}

/// Whether basic auth may be attached to a token request for `realm_host`
/// given the registry host the user contacted.
pub(crate) fn may_send_basic_auth(realm_host: &str, registry_host: &str) -> bool {
    if same_hostname(realm_host, registry_host) {
        return true;
    }
    let Some(domain) = approximate_registrable_domain(registry_host) else {
        return false;
    };
    host_is_or_under(realm_host, &domain)
}

fn resolve_host_addrs(host: &str) -> Result<Vec<IpAddr>, RegistryError> {
    let host = strip_brackets(host);
    // Lookup failure is allowed for validate's DNS step only when we treat it
    // as "no addresses to check"; callers that need a hard fail use other paths.
    // Here an empty result means "nothing blocked" (oras: allow on lookup fail).
    let Ok(iter) = (host, 0u16).to_socket_addrs() else {
        return Ok(Vec::new());
    };
    let mut addrs: Vec<IpAddr> = iter.map(socket_ip).map(unwrap_mapped).collect();
    addrs.sort_unstable();
    addrs.dedup();
    Ok(addrs)
}

/// Last two DNS labels of a hostname (`registry-1.docker.io` → `docker.io`).
/// IPs and single-label names have no domain for credential sharing.
fn approximate_registrable_domain(host: &str) -> Option<String> {
    let host = strip_brackets(host);
    if host.parse::<IpAddr>().is_ok() || is_localhost_name(host) {
        return None;
    }
    let mut labels = host.split('.').filter(|l| !l.is_empty());
    let mut last = None;
    let mut second = None;
    for label in labels.by_ref() {
        second = last;
        last = Some(label);
    }
    match (second, last) {
        (Some(a), Some(b)) => Some(format!(
            "{}.{}",
            a.to_ascii_lowercase(),
            b.to_ascii_lowercase()
        )),
        _ => None,
    }
}

fn host_is_or_under(host: &str, domain: &str) -> bool {
    let host = strip_brackets(host).to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn uri_host_owned(url: &str) -> Option<String> {
    url.parse::<ureq::http::Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_owned))
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Same DNS hostname, or both referring to loopback (`localhost` / `127.0.0.1` / `::1`).
fn same_hostname(a: &str, b: &str) -> bool {
    let a = strip_brackets(a);
    let b = strip_brackets(b);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    is_loopback_host(a) && is_loopback_host(b)
}

fn is_loopback_host(host: &str) -> bool {
    let host = strip_brackets(host);
    if is_localhost_name(host) {
        return true;
    }
    match host.parse::<IpAddr>().map(unwrap_mapped) {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn is_localhost_name(host: &str) -> bool {
    let host = strip_brackets(host);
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
            let octets = v4.octets();
            if octets[0] == 224 && octets[1] == 0 && octets[2] == 0 {
                return Some("link-local multicast");
            }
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
            if v6.segments()[0] == 0xff02 {
                return Some("link-local multicast");
            }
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
            let s = v6.segments();
            if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                return IpAddr::V4(Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    (s[6] & 0xff) as u8,
                    (s[7] >> 8) as u8,
                    (s[7] & 0xff) as u8,
                ));
            }
            if s[0] == 0x2002 {
                let b = v6.octets();
                return IpAddr::V4(Ipv4Addr::new(b[2], b[3], b[4], b[5]));
            }
            IpAddr::V6(v6)
        }
        other => other,
    }
}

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

/// Hostname of `url` for comparison helpers.
pub(crate) fn url_hostname(url: &str) -> Option<String> {
    uri_host_owned(url)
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
    }

    #[test]
    fn public_cross_host_https_realm_is_allowed() {
        validate_outbound_url(
            "https://auth.docker.io/token",
            "https://registry-1.docker.io/v2/",
        )
        .unwrap();
    }

    #[test]
    fn same_host_loopback_realm_is_allowed() {
        validate_outbound_url("http://127.0.0.1:5000/auth", "http://127.0.0.1:5000/v2/").unwrap();
        validate_outbound_url("http://localhost:5000/auth", "http://localhost:5000/v2/").unwrap();
    }

    #[test]
    fn localhost_and_loopback_ip_are_same_host() {
        validate_outbound_url("http://localhost:5000/auth", "http://127.0.0.1:5000/v2/").unwrap();
        validate_outbound_url("http://127.0.0.1:5000/auth", "http://localhost:5000/v2/").unwrap();
        assert!(same_hostname("localhost", "127.0.0.1"));
        assert!(same_hostname("::1", "localhost"));
    }

    #[test]
    fn rejects_tls_downgrade() {
        let err =
            validate_outbound_url("http://auth.example/token", "https://registry.example/v2/")
                .unwrap_err();
        assert!(err.to_string().contains("uses http"), "{err}");
    }

    #[test]
    fn rejects_imds_and_loopback_ip_literals() {
        for dest in [
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/token",
            "https://[::1]/token",
            "https://168.63.129.16/metadata",
        ] {
            match validate_outbound_url(dest, "https://registry.example/v2/") {
                Err(err) => assert!(err.to_string().contains("outbound"), "dest {dest} -> {err}"),
                Ok(()) => panic!("expected reject for {dest}"),
            }
        }
    }

    #[test]
    fn rejects_localhost_name_when_registry_differs() {
        let err = validate_outbound_url("http://localhost/token", "http://registry.example/v2/")
            .unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
    }

    #[test]
    fn rejects_unsupported_scheme() {
        let err = validate_outbound_url("ftp://auth.example/token", "https://registry.example/v2/")
            .unwrap_err();
        assert!(err.to_string().contains("unsupported scheme"), "{err}");
    }

    #[test]
    fn mapped_ipv6_loopback_is_blocked() {
        let err = validate_outbound_url(
            "https://[::ffff:127.0.0.1]/token",
            "https://registry.example/v2/",
        )
        .unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err}");
    }

    #[test]
    fn basic_auth_allowed_for_docker_hub_auth_host() {
        assert!(may_send_basic_auth(
            "auth.docker.io",
            "registry-1.docker.io"
        ));
        assert!(may_send_basic_auth(
            "registry-1.docker.io",
            "registry-1.docker.io"
        ));
    }

    #[test]
    fn basic_auth_refused_for_unrelated_public_host() {
        assert!(!may_send_basic_auth(
            "attacker.example",
            "registry-1.docker.io"
        ));
        assert!(!may_send_basic_auth(
            "docker.io.attacker.example",
            "registry-1.docker.io"
        ));
        assert!(!may_send_basic_auth("notdocker.io", "registry-1.docker.io"));
    }

    #[test]
    fn resolve_redirect_location_forms() {
        assert_eq!(
            resolve_redirect_location("https://reg.example/v2/foo", "https://cdn.example/blob")
                .unwrap(),
            "https://cdn.example/blob"
        );
        assert_eq!(
            resolve_redirect_location("https://reg.example/v2/foo", "/v2/bar").unwrap(),
            "https://reg.example/v2/bar"
        );
        assert_eq!(
            resolve_redirect_location("https://reg.example/v2/foo", "//cdn.example/x").unwrap(),
            "https://cdn.example/x"
        );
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
    }
}
