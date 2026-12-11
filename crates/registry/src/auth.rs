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
///
/// Commas inside quoted values (e.g. `scope="repository:ns/name:pull,push"`)
/// are not treated as separators.
pub(crate) fn parse_www_authenticate(header: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let header = header.trim();
    let rest = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .unwrap_or(header);

    let mut cur = String::new();
    let mut in_quotes = false;
    let mut parts: Vec<String> = Vec::new();
    for c in rest.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            ',' if !in_quotes => {
                let part = std::mem::take(&mut cur);
                if !part.trim().is_empty() {
                    parts.push(part);
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur);
    }

    for part in parts {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            let v = v.trim().trim_matches('"');
            out.insert(k.trim().to_ascii_lowercase(), v.to_string());
        }
    }
    out
}

/// Ask the challenge's `realm` for a bearer token for its `service` and
/// `scope`. Basic credentials are sent only when [`may_send_basic_auth`]
/// allows the realm host — same host, realm under the registry host, or
/// Docker Hub siblings / apex under the explicit `docker.io` allowlist.
/// There is no open eTLD+1 / public-suffix sibling sharing: curated PSL
/// heuristics cannot safely distinguish `example.co.uk` from
/// `amazonaws.com.cn`, so only the user-chosen registry tree and Hub are
/// trusted with the password.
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
    if let Some((user, pass)) = basic
        && may_send_basic_auth(realm, registry_url)
    {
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

    // Resolve twice and reject if *either* answer includes a blocked address
    // (DNS-rebinding probe that sometimes returns a private IP). The two sets
    // need not be identical — CDN hosts rotate among public A/AAAA records
    // (Docker Hub → CloudFront). Dial still re-filters via
    // [`SafeOutboundResolver`].
    let first = resolve_host_addrs(dest_host)?;
    let second = resolve_host_addrs(dest_host)?;
    for ip in first.iter().chain(second.iter()) {
        if let Some(reason) = blocked_address_reason(*ip) {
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

/// Whether basic auth may be attached to a token request for `realm_url`
/// given the registry URL the user contacted.
///
/// Fail-closed policy (no curated PSL / eTLD+1 sibling heuristic):
/// - same effective port (default 443/80 when omitted); cross-port never
/// - same host (including loopback identity), or
/// - realm host is a DNS subdomain of the registry host, or
/// - both hosts share a two-label apex in [`ORG_SIBLING_BASIC_AUTH_APEXES`]
///   (Docker Hub: `auth.docker.io` ↔ `registry-1.docker.io`)
///
/// Nested auth on any TLD still works via the subdomain rule
/// (`auth.registry.example.co.uk` under `registry.example.co.uk`). Arbitrary
/// siblings under a shared suffix do not receive credentials.
pub(crate) fn may_send_basic_auth(realm_url: &str, registry_url: &str) -> bool {
    // Credentials follow a host+port origin, not hostname alone.
    if !same_effective_port(realm_url, registry_url) {
        return false;
    }
    let realm_host = uri_host_owned(realm_url).unwrap_or_default();
    let registry_host = uri_host_owned(registry_url).unwrap_or_default();
    if same_hostname(&realm_host, &registry_host) {
        return true;
    }
    let realm = strip_brackets(&realm_host).to_ascii_lowercase();
    let registry = strip_brackets(&registry_host).to_ascii_lowercase();
    if realm.is_empty() || registry.is_empty() {
        return false;
    }
    // Realm under the registry host only. Do not invert: a parent realm
    // (`co.uk`, `io`, `github.io`) would steal credentials.
    if host_is_or_under(&realm, &registry) {
        return true;
    }
    let Some(common) = longest_common_dns_suffix(&realm, &registry) else {
        return false;
    };
    let label_count = common.split('.').filter(|l| !l.is_empty()).count();
    label_count == 2
        && ORG_SIBLING_BASIC_AUTH_APEXES
            .binary_search(&common.as_str())
            .is_ok()
}

/// Two-label org apexes where sibling registry/auth hosts are the same
/// credential tenant (Docker Hub). Keep sorted for `binary_search`.
/// Deliberately tiny and explicit — not a public-suffix list.
const ORG_SIBLING_BASIC_AUTH_APEXES: &[&str] = &["docker.io"];

/// Longest label-aligned DNS suffix shared by two hostnames.
fn longest_common_dns_suffix(a: &str, b: &str) -> Option<String> {
    let a_labels: Vec<&str> = a.split('.').filter(|l| !l.is_empty()).collect();
    let b_labels: Vec<&str> = b.split('.').filter(|l| !l.is_empty()).collect();
    let mut shared = 0usize;
    let max = a_labels.len().min(b_labels.len());
    while shared < max
        && a_labels[a_labels.len() - 1 - shared]
            .eq_ignore_ascii_case(b_labels[b_labels.len() - 1 - shared])
    {
        shared += 1;
    }
    if shared == 0 {
        return None;
    }
    Some(
        a_labels[a_labels.len() - shared..]
            .join(".")
            .to_ascii_lowercase(),
    )
}

fn resolve_host_addrs(host: &str) -> Result<Vec<IpAddr>, RegistryError> {
    let host = strip_brackets(host);
    // Fail closed: a lookup error or empty answer must not skip blocked-address
    // checks (validate-time miss + dial-time hit would otherwise SSRF).
    let iter = (host, 0u16).to_socket_addrs().map_err(|e| {
        RegistryError::Msg(format!("outbound host `{host}` could not be resolved: {e}"))
    })?;
    let mut addrs: Vec<IpAddr> = iter.map(socket_ip).map(unwrap_mapped).collect();
    addrs.sort_unstable();
    addrs.dedup();
    if addrs.is_empty() {
        return Err(RegistryError::Msg(format!(
            "outbound host `{host}` resolved to no addresses"
        )));
    }
    Ok(addrs)
}

/// ureq resolver that drops loopback / link-local / cloud-metadata answers for
/// DNS hostnames at dial time, closing the validate→dial rebinding window for
/// those addresses. IP literals and `localhost` / `*.localhost` pass through so
/// intentional local registries keep working; CDN hosts may still rotate among
/// public addresses.
#[derive(Debug, Default)]
pub(crate) struct SafeOutboundResolver {
    inner: ureq::unversioned::resolver::DefaultResolver,
}

impl ureq::unversioned::resolver::Resolver for SafeOutboundResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let addrs = self.inner.resolve(uri, config, timeout)?;
        let host = uri.host().unwrap_or("");
        let host = strip_brackets(host);
        // User-directed local / literal destinations: do not strip answers.
        if is_loopback_host(host) || host.parse::<IpAddr>().is_ok() {
            return Ok(addrs);
        }

        let mut filtered = self.empty();
        for addr in addrs.iter().copied() {
            if blocked_address_reason(socket_ip(addr)).is_none() {
                let _ = filtered.try_push(addr);
            }
        }
        if filtered.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(filtered)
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
            let octets = v4.octets();
            // Whole 0.0.0.0/8 (not only 0.0.0.0): oras-go blocks the prefix
            // because these addresses can alias localhost on Linux/macOS.
            if octets[0] == 0 {
                return Some("unspecified");
            }
            if v4.is_link_local() {
                return Some("link-local or unspecified");
            }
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

/// Whether two URLs share the same credential origin: equivalent host
/// (including loopback identity) and the same effective TCP port. Scheme is
/// not compared here; TLS downgrade is enforced separately by
/// [`validate_outbound_url`].
pub(crate) fn same_credential_origin(a: &str, b: &str) -> bool {
    let a_host = match uri_host_owned(a) {
        Some(h) => h,
        None => return false,
    };
    let b_host = match uri_host_owned(b) {
        Some(h) => h,
        None => return false,
    };
    same_hostname(&a_host, &b_host) && same_effective_port(a, b)
}

/// Effective port for credential-origin checks (`https` → 443, `http` → 80
/// when the URI omits an explicit port).
fn effective_port(url: &str) -> Option<u16> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    if let Some(port) = uri.port_u16() {
        return Some(port);
    }
    match uri.scheme_str()? {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    }
}

fn same_effective_port(a: &str, b: &str) -> bool {
    match (effective_port(a), effective_port(b)) {
        (Some(pa), Some(pb)) => pa == pb,
        _ => false,
    }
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
    fn blocked_address_reason_covers_ipv4_unspecified_slash_8() {
        assert_eq!(
            blocked_address_reason(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))),
            Some("unspecified")
        );
        assert_eq!(
            blocked_address_reason(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1))),
            Some("unspecified")
        );
        assert_eq!(
            blocked_address_reason(IpAddr::V4(Ipv4Addr::new(0, 255, 255, 255))),
            Some("unspecified")
        );
        // Mapped form of 0.0.0.1 must unwrap into the same /8 check.
        let err = validate_outbound_url(
            "https://[::ffff:0.0.0.1]/token",
            "https://registry.example/v2/",
        )
        .unwrap_err();
        assert!(err.to_string().contains("unspecified"), "{err}");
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
            "https://0.0.0.1/token",
            "https://0.1.2.3/token",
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
            "https://auth.docker.io/token",
            "https://registry-1.docker.io/v2/"
        ));
        // Explicit :443 matches the https default.
        assert!(may_send_basic_auth(
            "https://auth.docker.io:443/token",
            "https://registry-1.docker.io/v2/"
        ));
        assert!(may_send_basic_auth(
            "https://registry-1.docker.io/token",
            "https://registry-1.docker.io/v2/"
        ));
    }

    #[test]
    fn basic_auth_allowed_for_nested_realm_under_registry() {
        // Nested auth under the user-chosen registry works on any TLD,
        // including multi-part ccTLDs — without open eTLD+1 sibling sharing.
        assert!(may_send_basic_auth(
            "https://auth.registry.example.co.uk/token",
            "https://registry.example.co.uk/v2/"
        ));
        assert!(may_send_basic_auth(
            "https://auth.registry.company.example/token",
            "https://registry.company.example/v2/"
        ));
        assert!(may_send_basic_auth(
            "https://auth.registry.example.com/token",
            "https://registry.example.com/v2/"
        ));
    }

    #[test]
    fn basic_auth_refused_for_etld1_siblings_without_allowlist() {
        // No open eTLD+1 sibling sharing (would also match cloud tenants).
        assert!(!may_send_basic_auth(
            "https://auth.example.co.uk/token",
            "https://registry.example.co.uk/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://example.co.uk/token",
            "https://registry.example.co.uk/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://attacker.co.uk/token",
            "https://registry.example.co.uk/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://auth.other.co.uk/token",
            "https://registry.example.co.uk/v2/"
        ));
    }

    #[test]
    fn basic_auth_refused_for_parent_public_suffix_realm() {
        // Reverse subdomain (registry under realm) must not authorize a bare
        // public-suffix / multi-tenant parent as the token host.
        assert!(!may_send_basic_auth(
            "https://co.uk/token",
            "https://registry.example.co.uk/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://uk/token",
            "https://registry.example.co.uk/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://io/token",
            "https://registry-1.docker.io/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://github.io/token",
            "https://myapp.github.io/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://com/token",
            "https://registry.example.com/v2/"
        ));
    }

    #[test]
    fn basic_auth_refused_for_multi_tenant_apex_siblings() {
        assert!(!may_send_basic_auth(
            "https://attacker.github.io/token",
            "https://myapp.github.io/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://evil.herokuapp.com/token",
            "https://myapp.herokuapp.com/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://auth.example.com/token",
            "https://registry.example.com/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://evil.s3.amazonaws.com/token",
            "https://bucket.s3.amazonaws.com/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://evil.cloudapp.azure.com/token",
            "https://myapp.cloudapp.azure.com/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://evil.blogspot.co.uk/token",
            "https://myblog.blogspot.co.uk/v2/"
        ));
        // Multi-part ccTLD cloud tenants (former curated-list gap).
        assert!(!may_send_basic_auth(
            "https://evil.amazonaws.com.cn/token",
            "https://bucket.amazonaws.com.cn/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://evil.s3.cn-north-1.amazonaws.com.cn/token",
            "https://bucket.s3.cn-north-1.amazonaws.com.cn/v2/"
        ));
    }

    #[test]
    fn org_sibling_apexes_are_sorted_for_binary_search() {
        let mut sorted = ORG_SIBLING_BASIC_AUTH_APEXES.to_vec();
        sorted.sort_unstable();
        assert_eq!(ORG_SIBLING_BASIC_AUTH_APEXES, sorted.as_slice());
    }

    #[test]
    fn basic_auth_docker_io_apex_realm_still_allowed_via_allowlist() {
        // Parent of registry-1.docker.io, but only via the org apex allowlist
        // (two-label shared suffix), not a reverse subdomain bypass.
        assert!(may_send_basic_auth(
            "https://docker.io/token",
            "https://registry-1.docker.io/v2/"
        ));
    }

    #[test]
    fn basic_auth_refused_across_ports() {
        assert!(!may_send_basic_auth(
            "https://registry.example.com:8443/token",
            "https://registry.example.com/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://auth.registry.example.com:8443/token",
            "https://registry.example.com/v2/"
        ));
        assert!(!same_credential_origin(
            "https://registry.example.com:5000/v2/foo",
            "https://registry.example.com/v2/foo"
        ));
        assert!(same_credential_origin(
            "https://registry.example.com:443/v2/foo",
            "https://registry.example.com/v2/bar"
        ));
        assert!(same_credential_origin(
            "http://127.0.0.1:5000/v2/a",
            "http://localhost:5000/v2/b"
        ));
    }

    #[test]
    fn basic_auth_refused_for_unrelated_public_host() {
        assert!(!may_send_basic_auth(
            "https://attacker.example/token",
            "https://registry-1.docker.io/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://docker.io.attacker.example/token",
            "https://registry-1.docker.io/v2/"
        ));
        assert!(!may_send_basic_auth(
            "https://notdocker.io/token",
            "https://registry-1.docker.io/v2/"
        ));
    }

    #[test]
    fn resolve_host_addrs_fails_closed_on_nxdomain() {
        // `.invalid` is reserved (RFC 2606) and must not resolve.
        let err = resolve_host_addrs("no-such-host.invalid").unwrap_err();
        assert!(
            err.to_string().contains("could not be resolved")
                || err.to_string().contains("no addresses"),
            "{err}"
        );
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

    #[test]
    fn parse_www_authenticate_keeps_commas_inside_quoted_scope() {
        let map = parse_www_authenticate(
            r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:lib/alpine:pull,push""#,
        );
        assert_eq!(
            map.get("scope").map(String::as_str),
            Some("repository:lib/alpine:pull,push")
        );
        assert_eq!(
            map.get("service").map(String::as_str),
            Some("registry.example")
        );
    }
}
