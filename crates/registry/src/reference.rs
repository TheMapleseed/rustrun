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
    /// Parse `[registry/]repository[:tag|@digest]` the way Docker does: no
    /// registry means `docker.io`, a single-component name there gets
    /// `library/`, and no tag means `latest`.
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

    // The tag follows the last ':', unless that ':' is the port of a bare
    // `host:port` (then there is no tag).
    if let Some((name, tag)) = input.rsplit_once(':')
        && is_tag(tag)
        && !is_host_port(name)
    {
        return Ok((name, Some(tag.to_string()), None));
    }

    Ok((input, Some("latest".into()), None))
}

fn is_tag(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Whether `name` is only a registry (`localhost`, `registry.local:5000`)
/// with no repository path after it.
fn is_host_port(name: &str) -> bool {
    !name.contains('/')
        && (name == "localhost"
            || name.contains('.')
            || name
                .rsplit_once(':')
                .is_some_and(|(_, p)| p.chars().all(|c| c.is_ascii_digit())))
}

/// Split `name` into registry and repository. Without a leading host the
/// registry is `docker.io`; a host with no repository after it is invalid.
fn split_registry_repo(name: &str) -> Result<(String, String), ReferenceError> {
    if name.split('/').any(str::is_empty) {
        return Err(ReferenceError::Invalid(name.to_string()));
    }
    match name.split_once('/') {
        Some((host, repository)) if looks_like_host(host) => {
            validate_repository_path(repository)?;
            Ok((normalize_registry(host), repository.to_string()))
        }
        Some(_) => {
            validate_repository_path(name)?;
            Ok(("docker.io".into(), name.to_string()))
        }
        None if looks_like_host(name) => Err(ReferenceError::Invalid(name.to_string())),
        None => {
            validate_repository_path(name)?;
            Ok(("docker.io".into(), format!("library/{name}")))
        }
    }
}

/// Reject path traversal and other characters that must never reach a
/// registry URL path (`/v2/<name>/…`).
fn validate_repository_path(repository: &str) -> Result<(), ReferenceError> {
    for component in repository.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.contains('\\')
            || !component
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            return Err(ReferenceError::Invalid(repository.to_string()));
        }
    }
    Ok(())
}

/// A name component is a registry host when it has a `.` or a `:` port, or
/// is `localhost`; repository components never do.
fn looks_like_host(component: &str) -> bool {
    component.contains('.') || component.contains(':') || component == "localhost"
}

/// Docker Hub's other host names all mean `docker.io`.
fn normalize_registry(registry: &str) -> String {
    match registry {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".into(),
        other => other.to_string(),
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
    fn registry_and_repository_split() {
        let r = Reference::parse("library/alpine").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str()),
            ("docker.io", "library/alpine")
        );
        let r = Reference::parse("index.docker.io/foo/bar").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str()),
            ("docker.io", "foo/bar")
        );
        for bad in [
            "localhost",
            "ghcr.io",
            "foo//bar",
            "/foo",
            "foo/",
            "foo/../etc",
            "foo/./bar",
            "foo\\bar",
            "foo/bar baz",
        ] {
            assert!(Reference::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn localhost_registry() {
        let r = Reference::parse("localhost:5000/foo/bar:baz").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.repository, "foo/bar");
        assert_eq!(r.tag.as_deref(), Some("baz"));
    }
}
