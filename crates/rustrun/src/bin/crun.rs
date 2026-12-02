//! `crun` drop-in alias: same entrypoint as `rustrun`.
//!
//! Cargo rejects two `[[bin]]` targets that share one source file, so the alias
//! has its own root that includes the shared CLI as a module.

#![forbid(unsafe_code)]

#[path = "../main.rs"]
mod rustrun_main;

fn main() -> std::process::ExitCode {
    rustrun_main::main()
}
