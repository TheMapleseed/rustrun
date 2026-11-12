fn main() {
    let mut build = cc::Build::new();
    build.file("c/vararg.c");
    build.warnings(true);
    // vasprintf is a GNU extension; match historical error_vararg.c.
    build.define("_GNU_SOURCE", None);
    build.compile("crun_capi_vararg");
    println!("cargo:rerun-if-changed=c/vararg.c");
}
