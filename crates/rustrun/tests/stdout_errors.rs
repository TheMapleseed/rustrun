//! Output-error behaviour must match a C program: no Rust panic on a closed
//! pipe (`crun --version | head -1`) or a full device (`> /dev/full`).

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

const SIGPIPE: i32 = 13;

#[test]
fn closed_pipe_ends_with_sigpipe_not_a_panic() -> io::Result<()> {
    let (reader, writer) = io::pipe()?;
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_rustrun"))
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.signal(), Some(SIGPIPE), "{:?}", output.status);
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("panicked"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn full_device_is_ignored_like_printf() -> io::Result<()> {
    let full = OpenOptions::new().write(true).open("/dev/full")?;
    let output = Command::new(env!("CARGO_BIN_EXE_rustrun"))
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(full)
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(output.status.code(), Some(0), "{:?}", output.status);
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("panicked"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
