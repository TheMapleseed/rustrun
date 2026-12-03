//! Named tags (`repo:tag` → manifest digest), kept in `rustrun-tags.json`
//! beside the standard OCI `index.json`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::digest::ContentDigest;
use crate::error::StoreError;
use crate::write_atomic;

const TAGS_FILE: &str = "rustrun-tags.json";

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct TagFile {
    /// Image reference → manifest digest (`sha256:<hex>`).
    tags: BTreeMap<String, String>,
}

/// One named tag, as returned by [`crate::ImageStore::list_tags`].
#[derive(Clone, Debug)]
pub struct TagEntry {
    pub name: String,
    pub digest: ContentDigest,
}

fn tags_path(root: &Path) -> PathBuf {
    root.join(TAGS_FILE)
}

/// The tag file, or an empty one when no image has been tagged yet.
pub(crate) fn load(root: &Path) -> Result<TagFile, StoreError> {
    let path = tags_path(root);
    if !path.exists() {
        return Ok(TagFile::default());
    }
    let data = fs::read(&path).map_err(|e| StoreError::io(&path, e))?;
    Ok(serde_json::from_slice(&data)?)
}

pub(crate) fn save(root: &Path, file: &TagFile) -> Result<(), StoreError> {
    write_atomic(&tags_path(root), serde_json::to_vec_pretty(file)?)
}

pub(crate) fn set(root: &Path, name: &str, digest: &ContentDigest) -> Result<(), StoreError> {
    let mut file = load(root)?;
    file.tags.insert(name.to_string(), digest.as_str());
    save(root, &file)
}

pub(crate) fn get(root: &Path, name: &str) -> Result<Option<ContentDigest>, StoreError> {
    load(root)?
        .tags
        .get(name)
        .map(|digest| ContentDigest::parse(digest))
        .transpose()
}

/// Remove tag `name`; `false` when it did not exist.
pub(crate) fn remove(root: &Path, name: &str) -> Result<bool, StoreError> {
    let mut file = load(root)?;
    let removed = file.tags.remove(name).is_some();
    if removed {
        save(root, &file)?;
    }
    Ok(removed)
}

/// Every tag, sorted by name.
pub(crate) fn list(root: &Path) -> Result<Vec<TagEntry>, StoreError> {
    load(root)?
        .tags
        .into_iter()
        .map(|(name, digest)| {
            Ok(TagEntry {
                digest: ContentDigest::parse(&digest)?,
                name,
            })
        })
        .collect()
}
