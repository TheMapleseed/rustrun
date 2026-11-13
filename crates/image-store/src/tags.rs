//! Named tag index (repo:tag → manifest digest).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::digest::ContentDigest;
use crate::error::StoreError;

const TAGS_FILE: &str = "rustrun-tags.json";

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct TagFile {
    /// Map of reference (`name:tag` or `name@sha256:…` name key) → digest string.
    tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct TagEntry {
    pub name: String,
    pub digest: ContentDigest,
}

pub(crate) fn tags_path(root: &Path) -> std::path::PathBuf {
    root.join(TAGS_FILE)
}

pub(crate) fn load(root: &Path) -> Result<TagFile, StoreError> {
    let path = tags_path(root);
    if !path.exists() {
        return Ok(TagFile::default());
    }
    let data = fs::read(&path).map_err(|e| StoreError::io(&path, e))?;
    Ok(serde_json::from_slice(&data)?)
}

pub(crate) fn save(root: &Path, file: &TagFile) -> Result<(), StoreError> {
    let path = tags_path(root);
    let tmp = root.join(format!("{TAGS_FILE}.tmp"));
    let data = serde_json::to_vec_pretty(file)?;
    fs::write(&tmp, data).map_err(|e| StoreError::io(&tmp, e))?;
    fs::rename(&tmp, &path).map_err(|e| StoreError::io(&path, e))?;
    Ok(())
}

pub(crate) fn set(root: &Path, name: &str, digest: &ContentDigest) -> Result<(), StoreError> {
    let mut file = load(root)?;
    file.tags.insert(name.to_string(), digest.as_str());
    save(root, &file)
}

pub(crate) fn get(root: &Path, name: &str) -> Result<Option<ContentDigest>, StoreError> {
    let file = load(root)?;
    match file.tags.get(name) {
        Some(d) => Ok(Some(ContentDigest::parse(d)?)),
        None => Ok(None),
    }
}

pub(crate) fn remove(root: &Path, name: &str) -> Result<bool, StoreError> {
    let mut file = load(root)?;
    let removed = file.tags.remove(name).is_some();
    if removed {
        save(root, &file)?;
    }
    Ok(removed)
}

pub(crate) fn list(root: &Path) -> Result<Vec<TagEntry>, StoreError> {
    let file = load(root)?;
    let mut out = Vec::with_capacity(file.tags.len());
    for (name, digest) in file.tags {
        out.push(TagEntry {
            name,
            digest: ContentDigest::parse(&digest)?,
        });
    }
    Ok(out)
}
