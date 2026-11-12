//! Temporary conversion scaffold marker (historic `crun_rs_scaffold_version`).

#[unsafe(no_mangle)]
pub extern "C" fn crun_rs_scaffold_version() -> u32 {
    // Historic hybrid marker returned 0; bump so consumers can detect the
    // pure-Rust `libcrun-capi` ABI surface (≥1 error, ≥2 context+spec, ≥3 load).
    3
}
