//! Image references (`docker.io/library/alpine:latest`).

use std::fmt;

use thiserror::Error;

use rustrun_image_store::ContentDigest;

#[derive(Debug, Error)]
pub enum ReferenceError {
    #[error("empty image reference")]
    Empty,
    #[error("invalid image reference `{0}`")]
    Invalid(String),
}

/// Parsed registry image reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<ContentDigest>,
}

impl Reference {
    pub fn parse(input: &str) -> Result<Self, ReferenceError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(ReferenceError::Empty);
        }

        let (name_part, tag, digest) = split_name_tag_digest(input)?;
        let (registry, repository) = split_registry_repo(name_part)?;

        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Canonical name used in the local tag index.
    pub fn canonical_name(&self) -> String {
        let base = format!("{}/{}", self.registry, self.repository);
        if let Some(d) = &self.digest {
            format!("{base}@{d}")
        } else {
            let tag = self.tag.as_deref().unwrap_or("latest");
            format!("{base}:{tag}")
        }
    }

    /// Reference string sent to the registry (tag or digest).
    pub fn reference(&self) -> String {
        if let Some(d) = &self.digest {
            d.as_str()
        } else {
            self.tag.clone().unwrap_or_else(|| "latest".into())
        }
    }

    /// Host used for HTTPS (docker.io → registry-1.docker.io).
    pub fn registry_host(&self) -> &str {
        if self.registry == "docker.io" {
            "registry-1.docker.io"
        } else {
            &self.registry
        }
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.canonical_name())
    }
}

fn split_name_tag_digest(
    input: &str,
) -> Result<(&str, Option<String>, Option<ContentDigest>), ReferenceError> {
    if let Some((name, dig)) = input.split_once('@') {
        let digest =
            ContentDigest::parse(dig).map_err(|_| ReferenceError::Invalid(input.to_string()))?;
        return Ok((name, None, Some(digest)));
    }

    // Find a tag separator: last ':' where the right side looks like a tag and
    // the left side is not solely `host:port`.
    if let Some(idx) = input.rfind(':') {
        let name = &input[..idx];
        let tag = &input[idx + 1..];
        if is_tag(tag) && !is_host_port(name) {
            return Ok((name, Some(tag.to_string()), None));
        }
    }

    Ok((input, Some("latest".into()), None))
}

fn is_tag(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn is_host_port(name: &str) -> bool {
    // `localhost:5000` or `registry.local:5000` with no repository path.
    !name.contains('/')
        && (name == "localhost"
            || name.contains('.')
            || name
                .rsplit_once(':')
                .is_some_and(|(_, p)| p.chars().all(|c| c.is_ascii_digit())))
}

fn split_registry_repo(name: &str) -> Result<(String, String), ReferenceError> {
    let parts: Vec<&str> = name.split('/').collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return Err(ReferenceError::Invalid(name.to_string()));
    }

    let first = parts[0];
    let has_registry = first.contains('.') || first.contains(':') || first == "localhost";

    if has_registry {
        if parts.len() < 2 {
            return Err(ReferenceError::Invalid(name.to_string()));
        }
        let registry = normalize_registry(first.to_string());
        let repository = parts[1..].join("/");
        return Ok((registry, repository));
    }

    let repository = if parts.len() == 1 {
        format!("library/{}", parts[0])
    } else {
        parts.join("/")
    };
    Ok(("docker.io".into(), repository))
}

fn normalize_registry(registry: String) -> String {
    if registry == "index.docker.io" || registry == "registry-1.docker.io" {
        "docker.io".into()
    } else {
        registry
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_name() {
        let r = Reference::parse("alpine").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.repository, "library/alpine");
        assert_eq!(r.tag.as_deref(), Some("latest"));
        assert_eq!(r.canonical_name(), "docker.io/library/alpine:latest");
    }

    #[test]
    fn tagged() {
        let r = Reference::parse("ghcr.io/foo/bar:v1").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.repository, "foo/bar");
        assert_eq!(r.tag.as_deref(), Some("v1"));
    }

    #[test]
    fn digest_ref() {
        let r = Reference::parse(
            "alpine@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap();
        assert!(r.digest.is_some());
        assert!(r.canonical_name().contains('@'));
    }

    #[test]
    fn localhost_registry() {
        let r = Reference::parse("localhost:5000/foo/bar:baz").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.repository, "foo/bar");
        assert_eq!(r.tag.as_deref(), Some("baz"));
    }
}
