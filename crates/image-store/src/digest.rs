//! Content digests (`sha256:<hex>`).

use std::fmt;
use std::io::{self, Read, Write};
use std::str::FromStr;

use sha2::{Digest, Sha256};

use crate::error::StoreError;

/// A validated content digest; the only algorithm accepted is `sha256`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentDigest {
    algorithm: String,
    hex: String,
}

impl ContentDigest {
    /// Parse `sha256:<64 hex digits>`. The hex is stored lowercase, so two
    /// spellings of one digest compare equal and name the same blob file.
    pub fn parse(s: &str) -> Result<Self, StoreError> {
        let (alg, hex) = s
            .split_once(':')
            .ok_or_else(|| StoreError::InvalidDigest(s.to_string()))?;
        if alg != "sha256" {
            return Err(StoreError::InvalidDigest(s.to_string()));
        }
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StoreError::InvalidDigest(s.to_string()));
        }
        Ok(Self {
            algorithm: alg.to_string(),
            hex: hex.to_ascii_lowercase(),
        })
    }

    fn from_sha256(hasher: Sha256) -> Self {
        Self {
            algorithm: "sha256".into(),
            hex: hex::encode(hasher.finalize()),
        }
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn hex(&self) -> &str {
        &self.hex
    }

    /// `sha256:<hex>` form used in OCI descriptors (same as `Display`).
    pub fn as_str(&self) -> String {
        self.to_string()
    }

    /// Relative blob path under an OCI layout root: `blobs/sha256/<hex>`.
    pub fn blob_rel_path(&self) -> String {
        format!("blobs/{}/{}", self.algorithm, self.hex)
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm, self.hex)
    }
}

impl FromStr for ContentDigest {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// A writer that passes everything through to `inner` and hashes it on the
/// way, so content is digested while it is stored rather than read twice.
pub struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    /// Bytes accepted by `inner` so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn finalize(self) -> (W, ContentDigest) {
        (self.inner, ContentDigest::from_sha256(self.hasher))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Digest and length of everything `reader` yields.
pub fn hash_reader(mut reader: impl Read) -> Result<(ContentDigest, u64), io::Error> {
    let mut hasher = HashingWriter::new(io::sink());
    io::copy(&mut reader, &mut hasher)?;
    let length = hasher.written();
    let (_, digest) = hasher.finalize();
    Ok((digest, length))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_roundtrip() {
        let d = ContentDigest::parse(
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap();
        assert_eq!(d.hex().len(), 64);
        assert_eq!(
            d.as_str(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn reject_bad() {
        assert!(ContentDigest::parse("sha256:abc").is_err());
        assert!(ContentDigest::parse("md5:00").is_err());
    }

    #[test]
    fn empty_hash() {
        let (d, n) = hash_reader(std::io::empty()).unwrap();
        assert_eq!(n, 0);
        assert_eq!(
            d.as_str(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
