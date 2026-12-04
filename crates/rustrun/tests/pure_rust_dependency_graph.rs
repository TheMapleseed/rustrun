//! Guard: the shipped `rustrun` dependency graph contains no C.
//!
//! The product promise is "pure Rust, no C anywhere". This test resolves the
//! graph exactly as the release builds do (all features, every Linux release
//! target) and fails if any reachable crate
//!
//! * is a known C builder / C-library binding (`cc`, `cmake`, `ring`, `*-sys`
//!   that wrap C, ...),
//! * declares a native `links` library, or
//! * ships C / C++ / assembly source files.
//!
//! The only native code left is the platform C library that the Rust standard
//! library itself sits on, which no dependency choice can remove.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

const RELEASE_TARGETS: &[&str] = &[
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "riscv64gc-unknown-linux-musl",
    "powerpc64le-unknown-linux-musl",
    "s390x-unknown-linux-musl",
];

/// Crates that compile or bind C. Presence anywhere in the graph is a failure.
const DENIED_CRATES: &[&str] = &[
    "cc",
    "cmake",
    "bindgen",
    "clang-sys",
    "pkg-config",
    "vcpkg",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "zstd",
    "zstd-sys",
    "zstd-safe",
    "libz-sys",
    "libz-rs-sys",
    "bzip2-sys",
    "lzma-sys",
    "libsqlite3-sys",
    "libgit2-sys",
    "libloading",
    "libseccomp",
    "libseccomp-sys",
    "wasmtime",
    "wasmer",
    "blake3",
    // C ABI for the frozen bindings and C tests only; never part of rustrun.
    "libcrun-capi",
];

const NATIVE_SOURCE_EXTENSIONS: &[&str] = &["c", "cc", "cpp", "cxx", "h", "hpp", "s"];

/// Directories inside a crate that are never compiled into the product.
const NON_PRODUCT_DIRS: &[&str] = &["tests", "examples", "benches", "fuzz", "docs"];

fn cargo_metadata(target: &str) -> Value {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let out = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
        ])
        .args(["--filter-platform", target])
        .arg("--manifest-path")
        .arg(&manifest)
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed for {target}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("cargo metadata JSON")
}

/// `(name, version)` of every crate the compiler builds for `rustrun`.
///
/// Uses `cargo tree` (the real build graph). `cargo metadata` also lists
/// optional dependencies whose feature is off, which would be false positives.
fn built_crates(target: &str) -> BTreeSet<(String, String)> {
    let out = Command::new(env!("CARGO"))
        .args(["tree", "--locked", "--package", "rustrun", "--all-features"])
        .args([
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .args(["--target", target])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed for {target}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let name = it.next()?;
            let version = it.next()?.trim_start_matches('v');
            Some((name.to_string(), version.to_string()))
        })
        .collect()
}

fn native_sources(dir: &Path, depth: usize, found: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            let skip = depth == 0 && NON_PRODUCT_DIRS.contains(&name.as_str());
            if !skip && name != ".git" && name != "target" {
                native_sources(&path, depth + 1, found);
            }
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && NATIVE_SOURCE_EXTENSIONS.contains(&ext)
        {
            found.push(path.display().to_string());
        }
    }
}

#[test]
fn shipped_dependency_graph_contains_no_c() {
    let mut violations = BTreeSet::new();

    for target in RELEASE_TARGETS {
        let meta = cargo_metadata(target);
        let built = built_crates(target);
        assert!(built.len() > 10, "graph for {target} looks empty");

        for pkg in meta["packages"].as_array().expect("packages") {
            let name = pkg["name"].as_str().expect("package name");
            let version = pkg["version"].as_str().unwrap_or("?");
            if !built.contains(&(name.to_string(), version.to_string())) {
                continue;
            }

            if DENIED_CRATES.contains(&name) {
                violations.insert(format!("{target}: denied C crate `{name} {version}`"));
            }
            if let Some(lib) = pkg["links"].as_str() {
                violations.insert(format!(
                    "{target}: `{name} {version}` links native library `{lib}`"
                ));
            }
            let manifest = pkg["manifest_path"].as_str().expect("manifest_path");
            if let Some(dir) = Path::new(manifest).parent() {
                let mut found = Vec::new();
                native_sources(dir, 0, &mut found);
                for file in found {
                    violations.insert(format!(
                        "{target}: `{name} {version}` ships native source {file}"
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "the shipped dependency graph must be pure Rust, but found:\n{}",
        violations.into_iter().collect::<Vec<_>>().join("\n")
    );
}
