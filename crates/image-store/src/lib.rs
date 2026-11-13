//! OCI Image Layout content store for rustrun.
//!
//! Blobs live under `blobs/<alg>/<hex>` with digest verification on every write.
//! Named tags are tracked in `rustrun-tags.json` (engine metadata alongside the
//! standard `oci-layout` / `index.json`).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod digest;
mod error;
mod lock;
mod tags;

pub use digest::{ContentDigest, HashingWriter, hash_reader};
pub use error::StoreError;
pub use lock::StoreLock;
pub use tags::TagEntry;

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;

const OCI_LAYOUT_VERSION: &str = "1.0.0";
const ENV_STORE_ROOT: &str = "RUSTRUN_STORE";

/// Resolve the default store root (M7.1.4).
///
/// Order: `$RUSTRUN_STORE`, else rootful `/var/lib/rustrun`, else
/// `$XDG_DATA_HOME/rustrun` or `~/.local/share/rustrun`.
pub fn default_store_root() -> PathBuf {
    if let Ok(p) = env::var(ENV_STORE_ROOT) {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if local_is_root() {
        return PathBuf::from("/var/lib/rustrun");
    }
    if let Ok(xdg) = env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("rustrun");
        }
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".local/share/rustrun");
    }
    PathBuf::from("/var/lib/rustrun")
}

fn local_is_root() -> bool {
    #[cfg(unix)]
    {
        rustix::process::geteuid().is_root()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// On-disk OCI Image Layout store.
#[derive(Debug, Clone)]
pub struct ImageStore {
    root: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciIndex {
    #[serde(rename = "schemaVersion")]
    schema_version: i32,
    #[serde(default)]
    manifests: Vec<Descriptor>,
}

impl ImageStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| StoreError::io(&root, e))?;
        let store = Self { root };
        store.ensure_layout()?;
        Ok(store)
    }

    pub fn open_default() -> Result<Self, StoreError> {
        Self::open(default_store_root())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn lock(&self) -> Result<StoreLock, StoreError> {
        StoreLock::acquire(&self.root)
    }

    fn ensure_layout(&self) -> Result<(), StoreError> {
        let layout = self.root.join("oci-layout");
        if !layout.exists() {
            let body = json!({ "imageLayoutVersion": OCI_LAYOUT_VERSION });
            write_atomic(&layout, serde_json::to_vec_pretty(&body)?)?;
        }
        let blobs = self.root.join("blobs").join("sha256");
        fs::create_dir_all(&blobs).map_err(|e| StoreError::io(&blobs, e))?;
        let index = self.root.join("index.json");
        if !index.exists() {
            let body = OciIndex {
                schema_version: 2,
                manifests: Vec::new(),
            };
            write_atomic(&index, serde_json::to_vec_pretty(&body)?)?;
        }
        Ok(())
    }

    pub fn blob_path(&self, digest: &ContentDigest) -> PathBuf {
        self.root.join(digest.blob_rel_path())
    }

    pub fn has_blob(&self, digest: &ContentDigest) -> bool {
        self.blob_path(digest).is_file()
    }

    /// Write blob bytes, verifying the digest matches `expected` when set.
    /// When `expected` is `None`, the computed digest is returned.
    pub fn put_blob_reader(
        &self,
        expected: Option<&ContentDigest>,
        mut reader: impl Read,
    ) -> Result<(ContentDigest, u64), StoreError> {
        let tmp_dir = self.root.join("blobs").join("sha256");
        fs::create_dir_all(&tmp_dir).map_err(|e| StoreError::io(&tmp_dir, e))?;
        let tmp = tmp_dir.join(format!(".tmp-{}", std::process::id()));
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| StoreError::io(&tmp, e))?;
        let mut hasher = HashingWriter::new(file);
        io::copy(&mut reader, &mut hasher).map_err(|e| StoreError::io(&tmp, e))?;
        hasher.flush().map_err(|e| StoreError::io(&tmp, e))?;
        let written = hasher.written();
        let (file, actual) = hasher.finalize();
        drop(file);

        if let Some(exp) = expected {
            if &actual != exp {
                let _ = fs::remove_file(&tmp);
                return Err(StoreError::DigestMismatch {
                    expected: exp.as_str(),
                    actual: actual.as_str(),
                });
            }
        }

        let dest = self.blob_path(&actual);
        if dest.exists() {
            let _ = fs::remove_file(&tmp);
            return Ok((actual, written));
        }
        fs::rename(&tmp, &dest).map_err(|e| StoreError::io(&dest, e))?;
        Ok((actual, written))
    }

    pub fn put_blob_bytes(
        &self,
        expected: Option<&ContentDigest>,
        bytes: &[u8],
    ) -> Result<(ContentDigest, u64), StoreError> {
        self.put_blob_reader(expected, bytes)
    }

    pub fn open_blob(&self, digest: &ContentDigest) -> Result<File, StoreError> {
        let path = self.blob_path(digest);
        let mut file = File::open(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StoreError::BlobNotFound(digest.as_str())
            } else {
                StoreError::io(&path, e)
            }
        })?;
        // Verify digest on read for PCI-style integrity (M7.1.5).
        let (actual, _) = hash_reader(&mut file)?;
        if &actual != digest {
            return Err(StoreError::DigestMismatch {
                expected: digest.as_str(),
                actual: actual.as_str(),
            });
        }
        let file = File::open(&path).map_err(|e| StoreError::io(&path, e))?;
        Ok(file)
    }

    pub fn read_blob(&self, digest: &ContentDigest) -> Result<Vec<u8>, StoreError> {
        let mut f = self.open_blob(digest)?;
        // open_blob already verified; re-open left at start.
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .map_err(|e| StoreError::io(self.blob_path(digest), e))?;
        Ok(buf)
    }

    /// Record a manifest descriptor in `index.json` (dedupe by digest).
    pub fn add_index_manifest(&self, desc: Descriptor) -> Result<(), StoreError> {
        let path = self.root.join("index.json");
        let data = fs::read(&path).map_err(|e| StoreError::io(&path, e))?;
        let mut index: OciIndex = serde_json::from_slice(&data)?;
        if !index.manifests.iter().any(|m| m.digest == desc.digest) {
            index.manifests.push(desc);
            write_atomic(&path, serde_json::to_vec_pretty(&index)?)?;
        }
        Ok(())
    }

    pub fn tag(&self, name: &str, digest: &ContentDigest) -> Result<(), StoreError> {
        if !self.has_blob(digest) {
            return Err(StoreError::BlobNotFound(digest.as_str()));
        }
        tags::set(&self.root, name, digest)
    }

    pub fn resolve_tag(&self, name: &str) -> Result<ContentDigest, StoreError> {
        tags::get(&self.root, name)?.ok_or_else(|| StoreError::TagNotFound(name.to_string()))
    }

    pub fn untag(&self, name: &str) -> Result<(), StoreError> {
        if !tags::remove(&self.root, name)? {
            return Err(StoreError::TagNotFound(name.to_string()));
        }
        Ok(())
    }

    pub fn list_tags(&self) -> Result<Vec<TagEntry>, StoreError> {
        tags::list(&self.root)
    }
}

fn write_atomic(path: &Path, data: Vec<u8>) -> Result<(), StoreError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &data).map_err(|e| StoreError::io(&tmp, e))?;
    fs::rename(&tmp, path).map_err(|e| StoreError::io(path, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_and_verify_blob() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path()).unwrap();
        let payload = b"hello rustrun store";
        let (digest, n) = store.put_blob_bytes(None, payload).unwrap();
        assert_eq!(n, payload.len() as u64);
        assert!(store.has_blob(&digest));
        let got = store.read_blob(&digest).unwrap();
        assert_eq!(got, payload);

        let bad = ContentDigest::parse(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        assert!(store.put_blob_bytes(Some(&bad), payload).is_err());
    }

    #[test]
    fn tags_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path()).unwrap();
        let (digest, _) = store.put_blob_bytes(None, b"{}").unwrap();
        store
            .tag("docker.io/library/alpine:latest", &digest)
            .unwrap();
        assert_eq!(
            store
                .resolve_tag("docker.io/library/alpine:latest")
                .unwrap(),
            digest
        );
        let list = store.list_tags().unwrap();
        assert_eq!(list.len(), 1);
        store.untag("docker.io/library/alpine:latest").unwrap();
        assert!(
            store
                .resolve_tag("docker.io/library/alpine:latest")
                .is_err()
        );
    }

    #[test]
    fn lock_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path()).unwrap();
        let _l = store.lock().unwrap();
    }
}
