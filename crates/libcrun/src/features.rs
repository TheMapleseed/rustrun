//! OCI `features` document — pure Rust (no libcrun C / libocispec).

use serde_json::{Map, Value, json};

const OCI_VERSION_MIN: &str = "1.0.0";
const OCI_VERSION_MAX: &str = "1.1.0+dev";

const HOOKS: &[&str] = &[
    "prestart",
    "createRuntime",
    "createContainer",
    "startContainer",
    "poststart",
    "poststop",
];

const NAMESPACES: &[&str] = &["cgroup", "ipc", "mount", "network", "pid", "user", "uts"];

const SECCOMP_ACTIONS: &[&str] = &[
    "SCMP_ACT_ALLOW",
    "SCMP_ACT_ERRNO",
    "SCMP_ACT_KILL",
    "SCMP_ACT_KILL_PROCESS",
    "SCMP_ACT_KILL_THREAD",
    "SCMP_ACT_LOG",
    "SCMP_ACT_NOTIFY",
    "SCMP_ACT_TRACE",
    "SCMP_ACT_TRAP",
];

const SECCOMP_OPERATORS: &[&str] = &[
    "SCMP_CMP_NE",
    "SCMP_CMP_LT",
    "SCMP_CMP_LE",
    "SCMP_CMP_EQ",
    "SCMP_CMP_GE",
    "SCMP_CMP_GT",
    "SCMP_CMP_MASKED_EQ",
];

/// Seccomp architectures advertised in `features` (C `features.c` `archs[]`).
const SECCOMP_ARCHS: &[&str] = &[
    "SCMP_ARCH_AARCH64",
    "SCMP_ARCH_ARM",
    "SCMP_ARCH_MIPS",
    "SCMP_ARCH_MIPS64",
    "SCMP_ARCH_MIPS64N32",
    "SCMP_ARCH_MIPSEL",
    "SCMP_ARCH_MIPSEL64",
    "SCMP_ARCH_MIPSEL64N32",
    "SCMP_ARCH_PPC",
    "SCMP_ARCH_PPC64",
    "SCMP_ARCH_PPC64LE",
    "SCMP_ARCH_RISCV64",
    "SCMP_ARCH_S390",
    "SCMP_ARCH_S390X",
    "SCMP_ARCH_X32",
    "SCMP_ARCH_X86",
    "SCMP_ARCH_X86_64",
];

const MEMPOLICY_MODES: &[&str] = &[
    "MPOL_DEFAULT",
    "MPOL_PREFERRED",
    "MPOL_BIND",
    "MPOL_INTERLEAVE",
    "MPOL_LOCAL",
    "MPOL_PREFERRED_MANY",
    "MPOL_WEIGHTED_INTERLEAVE",
];

const MEMPOLICY_FLAGS: &[&str] = &[
    "MPOL_F_NUMA_BALANCING",
    "MPOL_F_RELATIVE_NODES",
    "MPOL_F_STATIC_NODES",
];

const UNSAFE_ANNOTATION_PREFIXES: &[&str] = &[
    "module.wasm.image/variant",
    "io.kubernetes.cri.container-type",
    "run.oci.",
    "org.criu.",
    "krun.",
];

/// Mount flag names from `mount_flags.perf` / `get_mount_flags_from_wordlist`.
const MOUNT_OPTIONS: &[&str] = &[
    "async",
    "atime",
    "bind",
    "copy-symlink",
    "defaults",
    "dest-nofollow",
    "dev",
    "diratime",
    "dirsync",
    "exec",
    "idmap",
    "iversion",
    "loud",
    "mand",
    "noatime",
    "nodev",
    "nodiratime",
    "noexec",
    "noiversion",
    "nomand",
    "norelatime",
    "nostrictatime",
    "nosuid",
    "private",
    "rasync",
    "ratime",
    "rbind",
    "rdev",
    "rdiratime",
    "rdirsync",
    "relatime",
    "remount",
    "rexec",
    "rmand",
    "rnoatime",
    "rnodev",
    "rnodiratime",
    "rnoexec",
    "rnomand",
    "rnorelatime",
    "rnostrictatime",
    "rnosuid",
    "ro",
    "rprivate",
    "rrelatime",
    "rro",
    "rrw",
    "rshared",
    "rslave",
    "rstrictatime",
    "rsuid",
    "rsync",
    "runbindable",
    "rw",
    "shared",
    "silent",
    "slave",
    "src-nofollow",
    "strictatime",
    "suid",
    "sync",
    "tmpcopyup",
    "unbindable",
];

/// Baseline capability names reported when libcap enumeration is unavailable.
const CAPABILITIES: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// Build-time / runtime knobs that used to come from `HAVE_*` in C.
#[derive(Debug, Clone)]
pub struct FeaturesConfig {
    pub seccomp_enabled: bool,
    pub systemd_cgroup: bool,
    pub criu_enabled: bool,
    pub wasm_handler: bool,
    pub package_version: String,
    pub git_commit: String,
    pub seccomp_version: Option<String>,
    pub capabilities: Vec<String>,
}

impl Default for FeaturesConfig {
    fn default() -> Self {
        let manager = crun_handlers::HandlerManager::new();
        // C: `run.oci.crun.wasm` when a handler named `wasm` is registered.
        let wasm_handler = cfg!(feature = "wasm") || manager.by_name("wasm").is_some();
        Self {
            seccomp_enabled: cfg!(feature = "seccomp"),
            systemd_cgroup: cfg!(feature = "systemd"),
            criu_enabled: cfg!(feature = "criu"),
            wasm_handler,
            package_version: env!("CARGO_PKG_VERSION").to_string(),
            git_commit: option_env!("CRUN_GIT_VERSION")
                .unwrap_or("unknown")
                .to_string(),
            seccomp_version: if cfg!(feature = "seccomp") {
                crun_seccomp::library_version()
            } else {
                None
            },
            capabilities: CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

fn strs(items: &[&str]) -> Vec<Value> {
    items
        .iter()
        .map(|s| Value::String((*s).to_string()))
        .collect()
}

fn bool_str(v: bool) -> Value {
    Value::String(if v { "true" } else { "false" }.to_string())
}

/// Build the OCI features JSON object (same shape as C `libcrun_container_get_features_json`).
pub fn features_value(cfg: &FeaturesConfig) -> Value {
    let mut linux = Map::new();
    linux.insert("namespaces".into(), Value::Array(strs(NAMESPACES)));
    linux.insert(
        "capabilities".into(),
        Value::Array(
            cfg.capabilities
                .iter()
                .map(|s| Value::String(s.clone()))
                .collect(),
        ),
    );
    linux.insert(
        "cgroup".into(),
        json!({
            "v1": true,
            "v2": true,
            "systemd": cfg.systemd_cgroup,
            "systemdUser": cfg.systemd_cgroup,
        }),
    );

    let mut seccomp = Map::new();
    seccomp.insert("enabled".into(), Value::Bool(cfg.seccomp_enabled));
    if cfg.seccomp_enabled {
        seccomp.insert("actions".into(), Value::Array(strs(SECCOMP_ACTIONS)));
        seccomp.insert("operators".into(), Value::Array(strs(SECCOMP_OPERATORS)));
        seccomp.insert("archs".into(), Value::Array(strs(SECCOMP_ARCHS)));
    }
    linux.insert("seccomp".into(), Value::Object(seccomp));

    linux.insert("apparmor".into(), json!({ "enabled": true }));
    linux.insert("selinux".into(), json!({ "enabled": true }));
    linux.insert(
        "mountExtensions".into(),
        json!({ "idmap": { "enabled": true } }),
    );
    linux.insert("intelRdt".into(), json!({ "enabled": true }));
    linux.insert("netDevices".into(), json!({ "enabled": true }));
    linux.insert(
        "memoryPolicy".into(),
        json!({
            "modes": strs(MEMPOLICY_MODES),
            "flags": strs(MEMPOLICY_FLAGS),
        }),
    );

    let mut annotations = Map::new();
    if let Some(ref ver) = cfg.seccomp_version {
        annotations.insert(
            "io.github.seccomp.libseccomp.version".into(),
            Value::String(ver.clone()),
        );
    }
    annotations.insert(
        "org.opencontainers.runc.checkpoint.enabled".into(),
        bool_str(cfg.criu_enabled),
    );
    annotations.insert(
        "run.oci.crun.checkpoint.enabled".into(),
        bool_str(cfg.criu_enabled),
    );
    annotations.insert(
        "run.oci.crun.commit".into(),
        Value::String(cfg.git_commit.clone()),
    );
    annotations.insert(
        "run.oci.crun.version".into(),
        Value::String(cfg.package_version.clone()),
    );
    annotations.insert("run.oci.crun.wasm".into(), bool_str(cfg.wasm_handler));

    json!({
        "ociVersionMin": OCI_VERSION_MIN,
        "ociVersionMax": OCI_VERSION_MAX,
        "hooks": strs(HOOKS),
        "mountOptions": strs(MOUNT_OPTIONS),
        "linux": Value::Object(linux),
        "annotations": Value::Object(annotations),
        "potentiallyUnsafeConfigAnnotations": strs(UNSAFE_ANNOTATION_PREFIXES),
    })
}

pub fn features_json(cfg: &FeaturesConfig) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&features_value(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_json_has_required_shape() {
        let cfg = FeaturesConfig {
            seccomp_enabled: true,
            systemd_cgroup: true,
            criu_enabled: false,
            wasm_handler: false,
            package_version: "0.0.0".into(),
            git_commit: "deadbeef".into(),
            seccomp_version: Some("2.5.0".into()),
            capabilities: CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
        };
        let v = features_value(&cfg);
        assert_eq!(v["ociVersionMin"], "1.0.0");
        assert_eq!(v["linux"]["seccomp"]["enabled"], true);
        let archs = v["linux"]["seccomp"]["archs"].as_array().expect("archs");
        assert!(archs.iter().any(|a| a == "SCMP_ARCH_X86_64"));
        assert_eq!(v["linux"]["cgroup"]["systemd"], true);
        assert_eq!(v["annotations"]["run.oci.crun.commit"], "deadbeef");
        assert_eq!(v["annotations"]["run.oci.crun.checkpoint.enabled"], "false");
        let mounts = v["mountOptions"].as_array().expect("mounts");
        assert!(mounts.iter().any(|m| m == "idmap"));
        assert!(mounts.iter().any(|m| m == "rbind"));
        let caps = v["linux"]["capabilities"].as_array().expect("caps");
        assert!(caps.iter().any(|c| c == "CAP_SYS_ADMIN"));
    }

    #[test]
    fn features_json_string_roundtrips() {
        let s = features_json(&FeaturesConfig::default()).expect("json");
        let v: Value = serde_json::from_str(&s).expect("parse");
        assert!(v.get("hooks").is_some());
    }
}
