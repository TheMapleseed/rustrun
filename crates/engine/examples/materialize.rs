//! Materialize an OCI runtime bundle from the local image store.
//!
//! Usage: `RUSTRUN_STORE=/path cargo run -p rustrun-engine --example materialize -- IMAGE OUTDIR`

fn main() {
    let store_path = std::env::var("RUSTRUN_STORE").unwrap_or_else(|_| {
        rustrun_engine::default_store_root()
            .to_string_lossy()
            .into_owned()
    });
    let image = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "alpine:latest".into());
    let out = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "/tmp/rustrun-bundle".into());
    let store = rustrun_engine::ImageStore::open(&store_path).expect("open store");
    let _ = std::fs::remove_dir_all(&out);
    rustrun_engine::materialize_bundle(
        &store,
        &image,
        std::path::Path::new(&out),
        Some(&["/bin/true".into()]),
    )
    .expect("materialize");
    println!("ok {out}");
}
