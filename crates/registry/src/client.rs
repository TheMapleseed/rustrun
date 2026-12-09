//! OCI Distribution pull client (HTTPS + rustls via ureq).

use std::io::Read;

use serde::Deserialize;
use serde_json::Value;

use rustrun_image_store::{ContentDigest, Descriptor, ImageStore};

use crate::auth::{
    AuthConfig, SafeOutboundResolver, basic_header, fetch_bearer_token, parse_www_authenticate,
    resolve_redirect_location, same_credential_origin, validate_outbound_url,
};
use crate::config::RegistriesConfig;
use crate::error::RegistryError;
use crate::reference::Reference;

pub const MEDIA_MANIFEST_V2: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const MEDIA_MANIFEST_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub const MEDIA_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MEDIA_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// Every manifest kind the client understands, so the registry does not fall
/// back to a legacy schema.
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json";

/// Largest manifest accepted. The OCI distribution spec expects manifests up
/// to 4 MiB to work; anything bigger is refused rather than read into memory.
const MAX_MANIFEST_BYTES: u64 = 4 << 20;
/// Redirect hops for manifest/blob GETs (CDN-friendly). Each `Location` is
/// checked with [`validate_outbound_url`] before it is followed.
const MAX_GET_REDIRECTS: u32 = 10;

/// Result of a successful pull into the local store.
#[derive(Clone, Debug)]
pub struct PullResult {
    pub reference: String,
    pub manifest_digest: ContentDigest,
    pub config_digest: ContentDigest,
    pub layer_digests: Vec<ContentDigest>,
}

#[derive(Clone, Debug)]
pub struct RegistryClient {
    agent: ureq::Agent,
    auth: AuthConfig,
    registries: RegistriesConfig,
}

impl Default for RegistryClient {
    fn default() -> Self {
        Self::from_config(AuthConfig::default(), RegistriesConfig::load_default())
    }
}

impl RegistryClient {
    /// Client using the default registries config; `insecure` allows plain
    /// HTTP to every registry.
    pub fn new(auth: AuthConfig, insecure: bool) -> Self {
        let mut registries = RegistriesConfig::load_default();
        if insecure {
            registries.insecure.push("*".into());
        }
        Self::from_config(auth, registries)
    }

    pub fn from_config(auth: AuthConfig, registries: RegistriesConfig) -> Self {
        Self {
            agent: new_agent(),
            auth,
            registries,
        }
    }

    /// Pull `image` into `store` and tag it under its canonical name.
    ///
    /// An image index is resolved to the manifest for this host's platform.
    /// The store stays locked for the whole pull.
    pub fn pull(
        &self,
        store: &ImageStore,
        image: &str,
        progress: &mut dyn FnMut(&str),
    ) -> Result<PullResult, RegistryError> {
        let reference = Reference::parse(image)?;
        let _lock = store.lock()?;

        progress(&format!("Resolving {}", reference.canonical_name()));
        let (manifest_bytes, manifest_digest, media_type) =
            self.fetch_manifest(store, &reference, progress)?;
        if !is_index(&media_type) {
            return self.store_image(
                store,
                &reference,
                &manifest_bytes,
                &manifest_digest,
                progress,
            );
        }

        let index: ImageIndex = serde_json::from_slice(&manifest_bytes)?;
        let platform = current_platform();
        let child_digest = ContentDigest::parse(&select_platform(&index, &platform)?.digest)?;
        progress(&format!(
            "Selected platform {} → {child_digest}",
            platform_str(&platform)
        ));
        let child_ref = Reference {
            digest: Some(child_digest.clone()),
            tag: None,
            ..reference.clone()
        };
        let (child_bytes, _, child_media_type) =
            self.fetch_manifest(store, &child_ref, progress)?;
        if is_index(&child_media_type) {
            return Err(RegistryError::Msg(
                "nested image index is not supported".into(),
            ));
        }
        self.store_image(store, &reference, &child_bytes, &child_digest, progress)
    }

    /// Fetch whatever config and layers of the manifest are not stored yet,
    /// then record the manifest in `index.json` and tag it. The manifest
    /// itself is already stored and verified by `fetch_manifest`.
    fn store_image(
        &self,
        store: &ImageStore,
        reference: &Reference,
        manifest_bytes: &[u8],
        manifest_digest: &ContentDigest,
        progress: &mut dyn FnMut(&str),
    ) -> Result<PullResult, RegistryError> {
        let manifest: ImageManifest = serde_json::from_slice(manifest_bytes)?;
        let config_digest = ContentDigest::parse(&manifest.config.digest)?;
        if !store.has_blob(&config_digest) {
            progress(&format!("Pulling config {config_digest}"));
            self.fetch_blob(store, reference, &config_digest, manifest.config.size)?;
        }

        let layer_count = manifest.layers.len();
        let mut layer_digests = Vec::with_capacity(layer_count);
        for (i, layer) in manifest.layers.iter().enumerate() {
            let digest = ContentDigest::parse(&layer.digest)?;
            let position = i + 1;
            if store.has_blob(&digest) {
                progress(&format!("Layer {position}/{layer_count} {digest} (cached)"));
            } else {
                progress(&format!("Pulling layer {position}/{layer_count} {digest}"));
                self.fetch_blob(store, reference, &digest, layer.size)?;
            }
            layer_digests.push(digest);
        }

        store.add_index_manifest(Descriptor {
            media_type: MEDIA_OCI_MANIFEST.to_string(),
            digest: manifest_digest.as_str(),
            size: manifest_bytes.len() as i64,
            annotations: None,
        })?;
        store.tag(&reference.canonical_name(), manifest_digest)?;

        Ok(PullResult {
            reference: reference.canonical_name(),
            manifest_digest: manifest_digest.clone(),
            config_digest,
            layer_digests,
        })
    }

    /// The manifest `reference` names, with its digest and media type, stored
    /// in `store` on the way. Content that does not hash to the reference's
    /// digest (or, for a tag, to the digest the registry claims) is rejected.
    /// A digest reference already in the store is not fetched again.
    fn fetch_manifest(
        &self,
        store: &ImageStore,
        reference: &Reference,
        progress: &mut dyn FnMut(&str),
    ) -> Result<(Vec<u8>, ContentDigest, String), RegistryError> {
        if let Some(digest) = &reference.digest
            && store.has_blob(digest)
        {
            let bytes = store.read_blob(digest)?;
            let media_type = sniff_media_type(&bytes);
            return Ok((bytes, digest.clone(), media_type));
        }

        let url = self.url(reference, "manifests", &reference.reference());
        progress(&format!("GET {url}"));
        let mut resp = self.get(&url, MANIFEST_ACCEPT)?;
        let media_type = media_type(&resp);
        let claimed_digest =
            header_str(&resp, "docker-content-digest").and_then(|s| ContentDigest::parse(s).ok());
        let mut bytes = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| RegistryError::Http(e.to_string()))?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(RegistryError::Msg(format!(
                "manifest at {url} is larger than {MAX_MANIFEST_BYTES} bytes"
            )));
        }
        // A digest reference pins the content. Otherwise the registry's claim
        // is used, and only as far as the bytes really hash to it.
        let expected = reference.digest.clone().or(claimed_digest);
        let (digest, _) = store.put_blob_bytes(expected.as_ref(), &bytes)?;
        Ok((bytes, digest, media_type))
    }

    /// Stream blob `digest` from the registry into `store`. When the
    /// descriptor gives a size, no more than that is downloaded and the blob
    /// must be exactly that long.
    fn fetch_blob(
        &self,
        store: &ImageStore,
        reference: &Reference,
        digest: &ContentDigest,
        size: Option<u64>,
    ) -> Result<(), RegistryError> {
        let url = self.url(reference, "blobs", &digest.as_str());
        let mut resp = self.get(&url, "*/*")?;
        let limit = size.map_or(u64::MAX, |size| size.saturating_add(1));
        let body = resp.body_mut().as_reader().take(limit);
        let (_, written) = store.put_blob_reader(Some(digest), body)?;
        match size {
            Some(size) if size != written => Err(RegistryError::Msg(format!(
                "blob {digest} is {written} bytes, its descriptor says {size}"
            ))),
            _ => Ok(()),
        }
    }

    /// `<scheme>://<host>/v2/<repository>/<kind>/<name>` for `reference`,
    /// going through a configured mirror.
    fn url(&self, reference: &Reference, kind: &str, name: &str) -> String {
        format!(
            "{}://{}/v2/{}/{kind}/{name}",
            self.scheme_for(reference),
            self.pull_host(reference),
            reference.repository,
        )
    }

    fn pull_host<'a>(&'a self, reference: &'a Reference) -> &'a str {
        let host = reference.registry_host();
        self.registries
            .mirror_for(host)
            .or_else(|| self.registries.mirror_for(&reference.registry))
            .unwrap_or(host)
    }

    fn scheme_for(&self, reference: &Reference) -> &'static str {
        let host = self.pull_host(reference);
        if self.registries.insecure.iter().any(|h| h == "*")
            || self.registries.is_insecure(host)
            || self.registries.is_insecure(&reference.registry)
        {
            "http"
        } else {
            "https"
        }
    }

    /// GET `url`, answering one bearer-token challenge if the registry
    /// replies 401. Redirects are followed manually so each `Location` can
    /// be checked like a bearer realm (SSRF / TLS downgrade). An error
    /// status becomes [`RegistryError::Status`]; the body is left for the
    /// caller to read.
    fn get(
        &self,
        url: &str,
        accept: &str,
    ) -> Result<ureq::http::Response<ureq::Body>, RegistryError> {
        let mut authorization = self
            .auth
            .basic
            .as_ref()
            .map(|(user, password)| basic_header(user, password));
        let mut current = url.to_string();
        let mut redirects = 0u32;
        let mut tried_bearer = false;

        loop {
            let mut request = self
                .agent
                .get(&current)
                .config()
                .max_redirects(0)
                .build()
                .header("Accept", accept);
            if let Some(value) = &authorization {
                request = request.header("Authorization", value);
            }
            let resp = request.call().map_err(RegistryError::from_ureq)?;
            let status = resp.status();

            if status.is_redirection() {
                if redirects >= MAX_GET_REDIRECTS {
                    return Err(RegistryError::Msg(format!(
                        "too many redirects fetching `{url}`"
                    )));
                }
                let location = header_str(&resp, "location").ok_or_else(|| {
                    RegistryError::Msg(format!("redirect from `{current}` without Location"))
                })?;
                let next = resolve_redirect_location(&current, location)?;
                validate_outbound_url(&next, url)?;
                // Do not forward credentials across host or port (CDN hops are
                // typically unauthenticated; token/basic stay on the registry
                // origin — hostname alone is not enough).
                if !same_credential_origin(&next, &current) {
                    authorization = None;
                }
                current = next;
                redirects += 1;
                continue;
            }

            if status == ureq::http::StatusCode::UNAUTHORIZED && !tried_bearer {
                tried_bearer = true;
                let challenge =
                    parse_www_authenticate(header_str(&resp, "www-authenticate").unwrap_or(""));
                let token =
                    fetch_bearer_token(&self.agent, url, &challenge, self.auth.basic.as_ref())?;
                authorization = Some(format!("Bearer {token}"));
                // Retry the original registry URL with the bearer token.
                current = url.to_string();
                redirects = 0;
                continue;
            }

            return RegistryError::check_status(resp);
        }
    }
}

/// The fields of an image manifest the pull uses; serde skips the rest.
#[derive(Debug, Deserialize)]
struct ImageManifest {
    config: Desc,
    layers: Vec<Desc>,
}

/// A blob descriptor in a manifest.
#[derive(Debug, Deserialize)]
struct Desc {
    digest: String,
    /// Required by the OCI spec; optional here so old manifests still load.
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ImageIndex {
    manifests: Vec<IndexManifest>,
}

#[derive(Debug, Deserialize)]
struct IndexManifest {
    digest: String,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Debug, Deserialize)]
struct Platform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    variant: Option<String>,
}

/// HTTP agent for registry traffic. Error statuses come back as responses so
/// a 401 challenge and error bodies can be read; `check_status` rejects them.
///
/// Crypto is [`ferritls_rustls`]: pure Rust (no `ring` / `aws-lc`), TLS 1.2+1.3,
/// RSA and ECDSA verification so public registries (docker.io and friends)
/// work. Certificate trust stays on ureq's webpki-roots path.
fn new_agent() -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(
            std::sync::Arc::new(ferritls_rustls::default_provider()),
        )
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .build();
    // Custom resolver re-filters blocked addresses at dial time so DNS
    // rebinding cannot turn a validated public name into IMDS/loopback.
    ureq::Agent::with_parts(
        config,
        ureq::unversioned::transport::DefaultConnector::default(),
        SafeOutboundResolver::default(),
    )
}

fn header_str<'a>(resp: &'a ureq::http::Response<ureq::Body>, name: &str) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

/// `Content-Type` without parameters (`; charset=…`).
fn media_type(resp: &ureq::http::Response<ureq::Body>) -> String {
    header_str(resp, "content-type")
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .unwrap_or("application/octet-stream")
        .to_string()
}

fn is_index(media_type: &str) -> bool {
    media_type == MEDIA_OCI_INDEX || media_type == MEDIA_MANIFEST_LIST
}

/// Media type of a stored manifest, which has no `Content-Type` to go by:
/// an index lists `manifests`, anything else is treated as an image manifest.
fn sniff_media_type(bytes: &[u8]) -> String {
    let is_index = serde_json::from_slice::<Value>(bytes)
        .is_ok_and(|manifest| manifest.get("manifests").is_some());
    if is_index {
        MEDIA_OCI_INDEX.to_string()
    } else {
        MEDIA_OCI_MANIFEST.to_string()
    }
}

/// This host as an OCI platform (Go architecture names).
fn current_platform() -> Platform {
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    Platform {
        architecture: architecture.into(),
        os: "linux".into(),
        variant: None,
    }
}

fn platform_str(p: &Platform) -> String {
    match &p.variant {
        Some(v) if !v.is_empty() => format!("{}/{}/{v}", p.os, p.architecture),
        _ => format!("{}/{}", p.os, p.architecture),
    }
}

/// The entry of `index` for `want`: an exact os / architecture (/ variant)
/// match, else the first entry for the same os. Entries without a platform
/// or with an `unknown` one (attestation manifests) are never chosen.
fn select_platform<'a>(
    index: &'a ImageIndex,
    want: &Platform,
) -> Result<&'a IndexManifest, RegistryError> {
    let candidates = || {
        index.manifests.iter().filter_map(|manifest| {
            let platform = manifest.platform.as_ref()?;
            let known = platform.os != "unknown" && platform.architecture != "unknown";
            known.then_some((manifest, platform))
        })
    };
    let exact = |platform: &Platform| {
        platform.os == want.os
            && platform.architecture == want.architecture
            && (want.variant.is_none() || want.variant == platform.variant)
    };
    candidates()
        .find(|(_, platform)| exact(platform))
        .or_else(|| candidates().find(|(_, platform)| platform.os == want.os))
        .map(|(manifest, _)| manifest)
        .ok_or(RegistryError::NoPlatformMatch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    use rustrun_image_store::hash_reader;

    type Routes = HashMap<String, (&'static str, Vec<u8>)>;

    fn digest_of(bytes: &[u8]) -> ContentDigest {
        hash_reader(bytes).unwrap().0
    }

    /// Serve `routes` (path → content type and body) over plain HTTP on
    /// 127.0.0.1, with a truthful `Docker-Content-Digest`. Returns
    /// `host:port`.
    fn serve(routes: Routes) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let routes = Arc::new(routes);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let routes = Arc::clone(&routes);
                std::thread::spawn(move || answer(stream, &routes));
            }
        });
        address
    }

    fn answer(mut stream: TcpStream, routes: &Routes) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        loop {
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                return;
            }
            let mut header = String::new();
            while reader.read_line(&mut header).unwrap_or(0) > 0 && header != "\r\n" {
                header.clear();
            }
            let path = request_line.split_whitespace().nth(1).unwrap_or("");
            let response = match routes.get(path) {
                Some((content_type, body)) => {
                    let mut response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n\
                         Docker-Content-Digest: {}\r\nContent-Length: {}\r\n\r\n",
                        digest_of(body),
                        body.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(body);
                    response
                }
                None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            };
            if stream.write_all(&response).is_err() {
                return;
            }
        }
    }

    /// A one-config, no-layer image: its manifest digest, and routes serving
    /// the manifest under `manifest_name` (a tag or digest) plus the config.
    fn image(manifest_name: impl Fn(&ContentDigest) -> String) -> (ContentDigest, Routes) {
        image_declaring_config_size(manifest_name, |size| size)
    }

    /// [`image`] whose manifest declares the config's size as
    /// `declared(real size)`.
    fn image_declaring_config_size(
        manifest_name: impl Fn(&ContentDigest) -> String,
        declared: impl Fn(usize) -> usize,
    ) -> (ContentDigest, Routes) {
        let config = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
        let config_digest = digest_of(&config);
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"{MEDIA_OCI_MANIFEST}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
            declared(config.len())
        )
        .into_bytes();
        let manifest_digest = digest_of(&manifest);
        let routes = HashMap::from([
            (
                format!("/v2/app/manifests/{}", manifest_name(&manifest_digest)),
                (MEDIA_OCI_MANIFEST, manifest),
            ),
            (
                format!("/v2/app/blobs/{config_digest}"),
                ("application/octet-stream", config),
            ),
        ]);
        (manifest_digest, routes)
    }

    fn pull(image: &str) -> Result<PullResult, RegistryError> {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path()).unwrap();
        RegistryClient::from_config(AuthConfig::default(), RegistriesConfig::default()).pull(
            &store,
            image,
            &mut |_| {},
        )
    }

    #[test]
    fn tag_pull_stores_the_served_manifest() {
        let (manifest_digest, routes) = image(|_| "v1".to_string());
        let host = serve(routes);
        let pulled = pull(&format!("{host}/app:v1")).unwrap();
        assert_eq!(pulled.manifest_digest, manifest_digest);
    }

    #[test]
    fn blob_must_match_its_descriptor_size() {
        for declared in [|size: usize| size - 1, |size: usize| size + 5] {
            let (_, routes) = image_declaring_config_size(|_| "v1".to_string(), declared);
            let host = serve(routes);
            assert!(pull(&format!("{host}/app:v1")).is_err());
        }
    }

    #[test]
    fn oversized_manifest_is_refused() {
        let routes = HashMap::from([(
            "/v2/app/manifests/v1".to_string(),
            (
                MEDIA_OCI_MANIFEST,
                vec![b' '; MAX_MANIFEST_BYTES as usize + 1],
            ),
        )]);
        let host = serve(routes);
        match pull(&format!("{host}/app:v1")) {
            Err(RegistryError::Msg(message)) => assert!(message.contains("larger than")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn digest_pinned_pull_accepts_the_pinned_manifest() {
        let (manifest_digest, routes) = image(|digest| digest.to_string());
        let host = serve(routes);
        let pulled = pull(&format!("{host}/app@{manifest_digest}")).unwrap();
        assert_eq!(pulled.manifest_digest, manifest_digest);
    }

    #[test]
    fn digest_pinned_pull_rejects_another_manifest() {
        let pinned = digest_of(b"the manifest that was pinned");
        let (_, routes) = image(|_| pinned.to_string());
        let host = serve(routes);
        let result = pull(&format!("{host}/app@{pinned}"));
        assert!(result.is_err(), "pull pinned to {pinned} gave {result:?}");
    }
}
