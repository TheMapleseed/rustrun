//! OCI Distribution pull client (HTTPS + rustls via ureq).

use std::io::Read;

use serde::Deserialize;
use serde_json::Value;

use rustrun_image_store::{ContentDigest, Descriptor, ImageStore};

use crate::auth::{AuthConfig, basic_header, fetch_bearer_token, parse_www_authenticate};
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
    /// then record the manifest in `index.json` and tag it.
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
            self.fetch_blob(store, reference, &config_digest)?;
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
                self.fetch_blob(store, reference, &digest)?;
            }
            layer_digests.push(digest);
        }

        // fetch_manifest stored the manifest under the digest the registry
        // reported; storing it under `manifest_digest` checks the two agree.
        if !store.has_blob(manifest_digest) {
            store.put_blob_bytes(Some(manifest_digest), manifest_bytes)?;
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
    /// in `store` on the way. A digest reference already in the store is not
    /// fetched again.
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
        let (bytes, header_digest, media_type) = self.get(&url, MANIFEST_ACCEPT)?;
        let digest = match header_digest {
            Some(digest) => digest,
            None => store.put_blob_bytes(None, &bytes)?.0,
        };
        if store.has_blob(&digest) {
            store.read_blob(&digest)?;
        } else {
            store.put_blob_bytes(Some(&digest), &bytes)?;
        }
        Ok((bytes, digest, media_type))
    }

    fn fetch_blob(
        &self,
        store: &ImageStore,
        reference: &Reference,
        digest: &ContentDigest,
    ) -> Result<(), RegistryError> {
        let url = self.url(reference, "blobs", &digest.as_str());
        let (bytes, _, _) = self.get(&url, "*/*")?;
        store.put_blob_bytes(Some(digest), &bytes)?;
        Ok(())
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
    /// replies 401. Returns the body, the digest the registry claims for it
    /// in `Docker-Content-Digest` (not verified here) and the media type.
    fn get(
        &self,
        url: &str,
        accept: &str,
    ) -> Result<(Vec<u8>, Option<ContentDigest>, String), RegistryError> {
        let mut request = self.agent.get(url).header("Accept", accept);
        if let Some((user, password)) = &self.auth.basic {
            request = request.header("Authorization", basic_header(user, password));
        }
        let mut resp = request.call().map_err(RegistryError::from_ureq)?;
        if resp.status() == ureq::http::StatusCode::UNAUTHORIZED {
            let challenge =
                parse_www_authenticate(header_str(&resp, "www-authenticate").unwrap_or(""));
            let token = fetch_bearer_token(&self.agent, &challenge, self.auth.basic.as_ref())?;
            resp = self
                .agent
                .get(url)
                .header("Accept", accept)
                .header("Authorization", format!("Bearer {token}"))
                .call()
                .map_err(RegistryError::from_ureq)?;
        }
        let mut resp = RegistryError::check_status(resp)?;

        let media_type = media_type(&resp);
        let claimed_digest =
            header_str(&resp, "docker-content-digest").and_then(|s| ContentDigest::parse(s).ok());
        let mut bytes = Vec::new();
        resp.body_mut()
            .as_reader()
            .read_to_end(&mut bytes)
            .map_err(|e| RegistryError::Http(e.to_string()))?;
        Ok((bytes, claimed_digest, media_type))
    }
}

#[derive(Debug, Deserialize)]
struct ImageManifest {
    config: Desc,
    layers: Vec<Desc>,
}

#[derive(Debug, Deserialize)]
struct Desc {
    digest: String,
    #[serde(default)]
    #[allow(dead_code)]
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    size: Option<i64>,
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
    #[serde(rename = "mediaType")]
    #[allow(dead_code)]
    media_type: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    size: Option<i64>,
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
fn new_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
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
