//! krun / libkrun handler (C `handlers/krun.c`).
//!
//! Behind feature `krun`. Pure-Rust scaffolding for OCI selection, feature
//! tags, config dump (CVE-2025-24965 unlink+rewrite), and device allow-lists.
//!
//! C `dlopen`s `libkrun*.so` and drives the 1.x C API (`krun_create_ctx` …
//! `krun_start_enter`). libkrun itself is Rust; crates.io `libkrun` is moving
//! to a native Rust API (2.0). Until that API covers crun's configure/start
//! surface, `run` fails closed rather than reintroducing FFI/`dlopen`.

use std::path::Path;

use crate::{
    ConfigureCtx, ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result,
};

/// Presence of this file marks a confidential SEV workload (C `KRUN_SEV_FILE`).
const KRUN_SEV_FILE: &str = "/krun-sev.json";
/// MicroVM configuration file read by the handler (C `KRUN_VM_FILE`).
const KRUN_VM_FILE: &str = "/.krun_vm.json";
/// Config dump consumed inside the guest (C `KRUN_CONFIG_FILE`).
const KRUN_CONFIG_FILE: &str = ".krun_config.json";

/// Fixed major/minor for optional TEE devices when created inside the rootfs
/// (C `libkrun_configure_container` device table).
#[cfg(target_os = "linux")]
mod host_devs {
    pub const KVM_MAJOR: u32 = 10;
    pub const KVM_MINOR: u32 = 232;
    pub const SEV_MAJOR: u32 = 10;
    pub const SEV_MINOR: u32 = 124;
    pub const NITRO_MAJOR: u32 = 10;
    pub const NITRO_MINOR: u32 = 122;
}

/// Handler matching C `handler_libkrun`.
pub struct KrunHandler;

impl Handler for KrunHandler {
    fn name(&self) -> &str {
        "krun"
    }

    fn feature_string(&self) -> Option<&str> {
        Some("LIBKRUN")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        // C dlopens libkrun / libkrun-sev / libkrun-awsnitro. Prefer a Cargo
        // `libkrun` dep (native Rust API) over FFI; until wired, keep cookie
        // empty and fail at `run` so feature tags still advertise LIBKRUN.
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        // C has no `can_handle_container` on krun — selection is by name /
        // argv0 (`crun-krun` / `--handler=krun`). Still accept the annotation
        // form used by other handlers for consistency.
        if let Some(ann) = container
            .annotations
            .and_then(|a| a.get("run.oci.handler"))
            .and_then(|v| v.as_deref())
        {
            return Ok(ann == "krun");
        }
        Ok(false)
    }

    fn configure_container(
        &self,
        _cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        ctx: &ConfigureCtx<'_>,
    ) -> Result<()> {
        match phase {
            ConfigurePhase::BeforeUserns => dump_krun_config(ctx),
            ConfigurePhase::AfterMounts => create_krun_devices(ctx.rootfs),
            _ => Ok(()),
        }
    }

    fn modify_oci_configuration(
        &self,
        _cookie: Option<&Cookie>,
        spec: &mut crun_oci_spec::Spec,
    ) -> Result<()> {
        // C `libkrun_modify_oci_configuration`: allow kvm (+ sev) and/or
        // nitro when present. Device type is `"a"` (all) in C.
        let has_kvm = host_device_present("/dev/kvm");
        let has_sev = host_device_present("/dev/sev");
        let has_nitro = host_device_present("/dev/nitro_enclaves");
        if !has_kvm && !has_nitro {
            return Ok(());
        }
        if has_kvm {
            allow_host_char_device(spec, "/dev/kvm", "a")?;
            if has_sev {
                allow_host_char_device(spec, "/dev/sev", "a")?;
            }
        }
        if has_nitro {
            allow_host_char_device(spec, "/dev/nitro_enclaves", "a")?;
        }
        let _ = (KRUN_SEV_FILE, KRUN_VM_FILE);
        Ok(())
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, _args: &[String]) -> Result<()> {
        Err(HandlerError::Message(format!(
            "handler `krun` cannot exec `{pathname}`: libkrun microVM launch not wired yet \
             (awaiting crates.io `libkrun` native Rust API coverage; refusing dlopen/FFI)"
        )))
    }
}

/// C BeforeUserns: unlink any untrusted `.krun_config.json`, then write the
/// runtime `state_dir/config.json` contents (CVE-2025-24965).
fn dump_krun_config(ctx: &ConfigureCtx<'_>) -> Result<()> {
    let dest = Path::new(ctx.rootfs).join(KRUN_CONFIG_FILE);
    // Never open an existing path under the user-controlled rootfs.
    let _ = std::fs::remove_file(&dest);

    let bytes = if let Some(src) = ctx.state_config_path {
        std::fs::read(src).map_err(|e| {
            HandlerError::Message(format!(
                "open `{}`: {}",
                src.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?
    } else {
        b"{}\n".to_vec()
    };

    // O_EXCL create: refuse if a race recreated the path.
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(&dest)
            .map_err(|e| {
                HandlerError::Message(format!(
                    "open `{}` for writing: {}",
                    dest.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        f.write_all(&bytes).map_err(|e| {
            HandlerError::Message(format!(
                "write to `{}`: {}",
                dest.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&dest, &bytes).map_err(|e| {
            HandlerError::Message(format!(
                "open `{}` for writing: {}",
                dest.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }
    Ok(())
}

/// C AfterMounts: create `/dev/kvm` (and SEV/nitro when host has them) unless
/// already present in the rootfs.
fn create_krun_devices(rootfs: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use host_devs::*;
        if !spec_has_device_node(rootfs, "dev/kvm") && host_device_present("/dev/kvm") {
            bind_or_mknod_char(rootfs, "dev/kvm", "/dev/kvm", KVM_MAJOR, KVM_MINOR)?;
        }
        if host_device_present("/dev/sev")
            && !spec_has_device_node(rootfs, "dev/sev")
            && host_device_present("/dev/kvm")
        {
            bind_or_mknod_char(rootfs, "dev/sev", "/dev/sev", SEV_MAJOR, SEV_MINOR)?;
        }
        if host_device_present("/dev/nitro_enclaves")
            && !spec_has_device_node(rootfs, "dev/nitro_enclaves")
        {
            bind_or_mknod_char(
                rootfs,
                "dev/nitro_enclaves",
                "/dev/nitro_enclaves",
                NITRO_MAJOR,
                NITRO_MINOR,
            )?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = rootfs;
    }
    Ok(())
}

fn host_device_present(path: &str) -> bool {
    Path::new(path).exists()
}

#[cfg(target_os = "linux")]
fn spec_has_device_node(rootfs: &str, rel: &str) -> bool {
    Path::new(rootfs).join(rel).exists()
}

#[cfg(target_os = "linux")]
fn bind_or_mknod_char(rootfs: &str, rel: &str, host: &str, major: u32, minor: u32) -> Result<()> {
    use std::path::PathBuf;

    use libcrun_sys::rustix::fs::{self as rfs, CWD, FileType, Mode};
    use libcrun_sys::rustix::mount;

    let dest: PathBuf = Path::new(rootfs).join(rel);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            HandlerError::Message(format!(
                "mkdir `{}`: {}",
                parent.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }
    if Path::new(host).exists() {
        if !dest.exists() {
            std::fs::File::create(&dest).map_err(|e| {
                HandlerError::Message(format!(
                    "create file `{}`: {}",
                    dest.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
        if mount::mount_bind(host, &dest).is_ok() {
            return Ok(());
        }
    }
    let mode = Mode::from_bits_truncate(0o666);
    let dev = rfs::makedev(major, minor);
    if !dest.exists() {
        rfs::mknodat(CWD, dest.as_os_str(), FileType::CharacterDevice, mode, dev).map_err(
            |e| {
                HandlerError::Message(format!(
                    "mknodat `{}`: {}",
                    dest.display(),
                    crun_utils::errno_message(e.raw_os_error())
                ))
            },
        )?;
    }
    Ok(())
}

fn allow_host_char_device(spec: &mut crun_oci_spec::Spec, path: &str, type_ch: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;

        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(()),
        };
        let rdev = meta.rdev();
        if rdev == 0 {
            return Ok(());
        }
        let major = i64::from(libcrun_sys::rustix::fs::major(rdev as _));
        let minor = i64::from(libcrun_sys::rustix::fs::minor(rdev as _));

        let linux = spec.linux.get_or_insert_with(Default::default);
        let resources = linux.resources.get_or_insert_with(Default::default);
        let devices = resources.devices.get_or_insert_with(Vec::new);
        devices.push(crun_oci_spec::LinuxDeviceCgroup {
            allow: Some(true),
            r#type: Some(type_ch.into()),
            major: Some(major),
            minor: Some(minor),
            access: Some("rwm".into()),
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (spec, path, type_ch);
    }
    Ok(())
}
