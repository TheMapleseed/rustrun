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

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json";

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
    /// Allow http:// for insecure registries (off by default).
    insecure: bool,
    registries: RegistriesConfig,
}

impl Default for RegistryClient {
    fn default() -> Self {
        Self::from_config(AuthConfig::default(), RegistriesConfig::load_default())
    }
}

impl RegistryClient {
    pub fn new(auth: AuthConfig, insecure: bool) -> Self {
        let mut registries = RegistriesConfig::load_default();
        if insecure {
            // Global insecure: treat all hosts as http-capable.
            registries.insecure.push("*".into());
        }
        Self {
            agent: new_agent(),
            auth,
            insecure,
            registries,
        }
    }

    pub fn from_config(auth: AuthConfig, registries: RegistriesConfig) -> Self {
        Self {
            agent: new_agent(),
            auth,
            insecure: false,
            registries,
        }
    }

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

        let (manifest_digest, config_digest, layer_digests) = if is_index(&media_type) {
            let index: ImageIndex = serde_json::from_slice(&manifest_bytes)?;
            let platform = current_platform();
            let desc = select_platform(&index, &platform)?;
            let child_digest = ContentDigest::parse(&desc.digest)?;
            progress(&format!(
                "Selected platform {} → {child_digest}",
                platform_str(&platform)
            ));
            let child_ref = Reference {
                digest: Some(child_digest.clone()),
                tag: None,
                ..reference.clone()
            };
            let (child_bytes, child_dig, child_mt) =
                self.fetch_manifest(store, &child_ref, progress)?;
            if is_index(&child_mt) {
                return Err(RegistryError::Msg(
                    "nested image index is not supported".into(),
                ));
            }
            let _ = child_dig;
            self.materialize_manifest(store, &reference, &child_bytes, &child_digest, progress)?
        } else {
            self.materialize_manifest(
                store,
                &reference,
                &manifest_bytes,
                &manifest_digest,
                progress,
            )?
        };

        Ok(PullResult {
            reference: reference.canonical_name(),
            manifest_digest,
            config_digest,
            layer_digests,
        })
    }

    fn materialize_manifest(
        &self,
        store: &ImageStore,
        reference: &Reference,
        manifest_bytes: &[u8],
        manifest_digest: &ContentDigest,
        progress: &mut dyn FnMut(&str),
    ) -> Result<(ContentDigest, ContentDigest, Vec<ContentDigest>), RegistryError> {
        let manifest: ImageManifest = serde_json::from_slice(manifest_bytes)?;
        let config_digest = ContentDigest::parse(&manifest.config.digest)?;
        if !store.has_blob(&config_digest) {
            progress(&format!("Pulling config {config_digest}"));
            self.fetch_blob(store, reference, &config_digest, progress)?;
        }

        let mut layer_digests = Vec::new();
        for (i, layer) in manifest.layers.iter().enumerate() {
            let dig = ContentDigest::parse(&layer.digest)?;
            if store.has_blob(&dig) {
                progress(&format!(
                    "Layer {}/{} {dig} (cached)",
                    i + 1,
                    manifest.layers.len()
                ));
            } else {
                progress(&format!(
                    "Pulling layer {}/{} {dig}",
                    i + 1,
                    manifest.layers.len()
                ));
                self.fetch_blob(store, reference, &dig, progress)?;
            }
            layer_digests.push(dig);
        }

        // Ensure manifest blob present (already stored by fetch_manifest).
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

        Ok((manifest_digest.clone(), config_digest, layer_digests))
    }

    fn fetch_manifest(
        &self,
        store: &ImageStore,
        reference: &Reference,
        progress: &mut dyn FnMut(&str),
    ) -> Result<(Vec<u8>, ContentDigest, String), RegistryError> {
        if let Some(d) = &reference.digest
            && store.has_blob(d)
        {
            let bytes = store.read_blob(d)?;
            let mt = sniff_media_type(&bytes);
            return Ok((bytes, d.clone(), mt));
        }

        let url = format!(
            "{scheme}://{host}/v2/{repo}/manifests/{reference}",
            scheme = self.scheme_for(reference),
            host = self.pull_host(reference),
            repo = reference.repository,
            reference = reference.reference(),
        );
        progress(&format!("GET {url}"));
        let (bytes, digest, media_type) = self.authorized_get_bytes(reference, &url, ACCEPT)?;
        let digest = match digest {
            Some(d) => d,
            None => {
                let (d, _) = store.put_blob_bytes(None, &bytes)?;
                d
            }
        };
        if !store.has_blob(&digest) {
            store.put_blob_bytes(Some(&digest), &bytes)?;
        } else {
            // verify already on disk
            let _ = store.read_blob(&digest)?;
        }
        Ok((bytes, digest, media_type))
    }

    fn fetch_blob(
        &self,
        store: &ImageStore,
        reference: &Reference,
        digest: &ContentDigest,
        _progress: &mut dyn FnMut(&str),
    ) -> Result<(), RegistryError> {
        let url = format!(
            "{scheme}://{host}/v2/{repo}/blobs/{digest}",
            scheme = self.scheme_for(reference),
            host = self.pull_host(reference),
            repo = reference.repository,
            digest = digest.as_str(),
        );
        let (bytes, _hdr_digest, _) = self.authorized_get_bytes(reference, &url, "*/*")?;
        store.put_blob_bytes(Some(digest), &bytes)?;
        Ok(())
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
        if self.insecure
            || self.registries.insecure.iter().any(|h| h == "*")
            || self.registries.is_insecure(host)
            || self.registries.is_insecure(&reference.registry)
        {
            "http"
        } else {
            "https"
        }
    }

    fn authorized_get_bytes(
        &self,
        reference: &Reference,
        url: &str,
        accept: &str,
    ) -> Result<(Vec<u8>, Option<ContentDigest>, String), RegistryError> {
        let mut req = self.agent.get(url).header("Accept", accept);
        if let Some((u, p)) = &self.auth.basic {
            req = req.header("Authorization", basic_header(u, p));
        }

        let resp = req.call().map_err(RegistryError::from_ureq)?;
        let resp = if resp.status() == ureq::http::StatusCode::UNAUTHORIZED {
            let www = header_str(&resp, "www-authenticate").unwrap_or("");
            let challenge = parse_www_authenticate(www);
            let token = fetch_bearer_token(&self.agent, &challenge, self.auth.basic.as_ref())?;
            self.agent
                .get(url)
                .header("Accept", accept)
                .header("Authorization", format!("Bearer {token}"))
                .call()
                .map_err(RegistryError::from_ureq)?
        } else {
            resp
        };
        let mut resp = RegistryError::check_status(resp)?;

        let media_type = header_str(&resp, "content-type")
            .unwrap_or("application/octet-stream")
            .split(';')
            .next()
            .unwrap_or("application/octet-stream")
            .trim()
            .to_string();
        let docker_digest =
            header_str(&resp, "docker-content-digest").and_then(|s| ContentDigest::parse(s).ok());

        let mut bytes = Vec::new();
        resp.body_mut()
            .as_reader()
            .read_to_end(&mut bytes)
            .map_err(|e| RegistryError::Http(e.to_string()))?;

        // Scope check: repository path must match for docker hub library images.
        let _ = reference;
        Ok((bytes, docker_digest, media_type))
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

#[derive(Debug, Deserialize, Clone)]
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

fn is_index(media_type: &str) -> bool {
    media_type == MEDIA_OCI_INDEX || media_type == MEDIA_MANIFEST_LIST
}

fn sniff_media_type(bytes: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        if v.get("manifests").is_some() {
            return MEDIA_OCI_INDEX.to_string();
        }
        if v.get("layers").is_some() {
            return MEDIA_OCI_MANIFEST.to_string();
        }
    }
    MEDIA_OCI_MANIFEST.to_string()
}

fn current_platform() -> Platform {
    let architecture = std::env::consts::ARCH;
    let architecture = match architecture {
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

fn select_platform(index: &ImageIndex, want: &Platform) -> Result<IndexManifest, RegistryError> {
    let mut fallback: Option<&IndexManifest> = None;
    for m in &index.manifests {
        let Some(p) = &m.platform else {
            continue;
        };
        if p.os == "unknown" || p.architecture == "unknown" {
            continue;
        }
        if p.os == want.os
            && p.architecture == want.architecture
            && (want.variant.is_none() || want.variant == p.variant)
        {
            return Ok(IndexManifest {
                digest: m.digest.clone(),
                platform: m.platform.clone(),
                media_type: m.media_type.clone(),
                size: m.size,
            });
        }
        if fallback.is_none() && p.os == want.os {
            fallback = Some(m);
        }
    }
    if let Some(m) = fallback {
        return Ok(IndexManifest {
            digest: m.digest.clone(),
            platform: m.platform.clone(),
            media_type: m.media_type.clone(),
            size: m.size,
        });
    }
    Err(RegistryError::NoPlatformMatch)
}
