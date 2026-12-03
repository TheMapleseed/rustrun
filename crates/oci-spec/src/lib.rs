//! Serde types for the OCI runtime spec (`config.json`).
//!
//! Every field is optional and unknown fields are ignored, so configs written
//! by engines with their own extensions, or with explicit `null`s, still
//! load. Whether a field is required is decided where it is used.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Deserialize a string list that may also hold numbers, booleans or nulls,
/// as written by tools that build `args` / `env` from untyped values (an
/// argv of `["isatty", 0]`). Scalars keep their JSON text; null becomes an
/// empty string.
fn deserialize_string_vec<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(values) = Option::<Vec<Value>>::deserialize(deserializer)? else {
        return Ok(None);
    };
    values
        .into_iter()
        .map(|value| match value {
            Value::String(s) => Ok(s),
            Value::Number(n) => Ok(n.to_string()),
            Value::Bool(b) => Ok(b.to_string()),
            Value::Null => Ok(String::new()),
            other => Err(serde::de::Error::custom(format!(
                "expected string or number in string list, got {other}"
            ))),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Top-level OCI runtime configuration (`config.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Spec {
    pub oci_version: Option<String>,
    pub process: Option<Process>,
    pub root: Option<Root>,
    pub hostname: Option<String>,
    pub domainname: Option<String>,
    pub mounts: Option<Vec<Mount>>,
    pub linux: Option<Linux>,
    pub hooks: Option<Hooks>,
    pub annotations: Option<HashMap<String, Option<String>>>,
}

impl Spec {
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// The value of annotation `key`; an annotation set to `null` counts as
    /// absent.
    pub fn annotation(&self, key: &str) -> Option<&str> {
        self.annotations
            .as_ref()?
            .get(key)
            .and_then(|v| v.as_deref())
    }
}

/// OCI `process`: what runs in the container and with which credentials.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Process {
    pub terminal: Option<bool>,
    pub console_size: Option<ConsoleSize>,
    pub user: Option<User>,
    #[serde(default, deserialize_with = "deserialize_string_vec")]
    pub args: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_string_vec")]
    pub env: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub capabilities: Option<Capabilities>,
    pub rlimits: Option<Vec<Rlimit>>,
    pub no_new_privileges: Option<bool>,
    pub apparmor_profile: Option<String>,
    pub selinux_label: Option<String>,
    pub oom_score_adj: Option<i32>,
    #[serde(rename = "execCPUAffinity")]
    pub exec_cpu_affinity: Option<ExecCpuAffinity>,
    pub io_priority: Option<IoPriority>,
    pub scheduler: Option<Scheduler>,
}

impl Process {
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// OCI `process.execCPUAffinity`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecCpuAffinity {
    pub initial: Option<String>,
    #[serde(rename = "final")]
    pub final_: Option<String>,
}

/// OCI `process.ioPriority`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IoPriority {
    pub class: Option<String>,
    pub priority: Option<i32>,
}

/// OCI `process.scheduler`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scheduler {
    pub policy: Option<String>,
    pub nice: Option<i32>,
    pub priority: Option<u32>,
    pub flags: Option<Vec<String>>,
    pub runtime: Option<u64>,
    pub deadline: Option<u64>,
    pub period: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConsoleSize {
    pub height: Option<u64>,
    pub width: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub additional_gids: Option<Vec<u32>>,
    pub username: Option<String>,
    /// Process file-creation mask (`process.user.umask`).
    pub umask: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub bounding: Option<Vec<String>>,
    pub effective: Option<Vec<String>>,
    pub inheritable: Option<Vec<String>>,
    pub permitted: Option<Vec<String>>,
    pub ambient: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Rlimit {
    #[serde(rename = "type")]
    pub r#type: Option<String>,
    pub hard: Option<u64>,
    pub soft: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Root {
    pub path: Option<String>,
    pub readonly: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mount {
    pub destination: Option<String>,
    #[serde(rename = "type")]
    pub r#type: Option<String>,
    pub source: Option<String>,
    pub options: Option<Vec<String>>,
    /// Per-mount UID mappings for idmapped mounts.
    pub uid_mappings: Option<Vec<IdMapping>>,
    /// Per-mount GID mappings for idmapped mounts.
    pub gid_mappings: Option<Vec<IdMapping>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Linux {
    pub namespaces: Option<Vec<LinuxNamespace>>,
    pub uid_mappings: Option<Vec<IdMapping>>,
    pub gid_mappings: Option<Vec<IdMapping>>,
    pub resources: Option<LinuxResources>,
    pub cgroups_path: Option<String>,
    pub devices: Option<Vec<LinuxDevice>>,
    pub masked_paths: Option<Vec<String>>,
    pub readonly_paths: Option<Vec<String>>,
    pub mount_label: Option<String>,
    /// Root filesystem mount propagation (`rprivate`, `rshared`, `rslave`, …).
    pub rootfs_propagation: Option<String>,
    pub sysctl: Option<HashMap<String, String>>,
    pub seccomp: Option<LinuxSeccomp>,
    pub personality: Option<LinuxPersonality>,
    pub time_offsets: Option<LinuxTimeOffsets>,
    pub net_devices: Option<HashMap<String, Option<LinuxNetDevice>>>,
    pub memory_policy: Option<LinuxMemoryPolicy>,
    pub intel_rdt: Option<LinuxIntelRdt>,
}

/// OCI `linux.intelRdt`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxIntelRdt {
    #[serde(rename = "closID")]
    pub clos_id: Option<String>,
    #[serde(rename = "l3CacheSchema")]
    pub l3_cache_schema: Option<String>,
    #[serde(rename = "memBwSchema")]
    pub mem_bw_schema: Option<String>,
    pub schemata: Option<Vec<String>>,
    pub enable_monitoring: Option<bool>,
}

/// OCI `linux.memoryPolicy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxMemoryPolicy {
    pub mode: Option<String>,
    pub nodes: Option<String>,
    pub flags: Option<Vec<String>>,
}

/// OCI `linux.timeOffsets`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxTimeOffsets {
    pub monotonic: Option<LinuxTimeOffset>,
    pub boottime: Option<LinuxTimeOffset>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxTimeOffset {
    pub secs: Option<i64>,
    pub nanosecs: Option<u32>,
}

/// OCI `linux.netDevices` entry (host interface moved into the container).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxNetDevice {
    pub name: Option<String>,
}

/// OCI `linux.personality`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxPersonality {
    pub domain: Option<String>,
    pub flags: Option<Vec<String>>,
}

/// OCI `linux.seccomp`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSeccomp {
    pub default_action: Option<String>,
    pub default_errno_ret: Option<u32>,
    pub architectures: Option<Vec<String>>,
    pub flags: Option<Vec<String>>,
    pub listener_path: Option<String>,
    pub listener_metadata: Option<String>,
    pub syscalls: Option<Vec<LinuxSyscall>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSyscall {
    pub names: Option<Vec<String>>,
    pub action: Option<String>,
    pub errno_ret: Option<u32>,
    pub args: Option<Vec<LinuxSeccompArg>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSeccompArg {
    pub index: Option<u32>,
    pub value: Option<u64>,
    pub value_two: Option<u64>,
    pub op: Option<String>,
}

/// OCI `linux.devices` entry (device node creation).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxDevice {
    pub path: Option<String>,
    #[serde(rename = "type")]
    pub r#type: Option<String>,
    pub major: Option<i64>,
    pub minor: Option<i64>,
    pub file_mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxNamespace {
    #[serde(rename = "type")]
    pub r#type: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdMapping {
    /// OCI `containerID` (capital `ID`, not camelCase `containerId`).
    #[serde(rename = "containerID", alias = "containerId")]
    pub container_id: Option<u32>,
    /// OCI `hostID`.
    #[serde(rename = "hostID", alias = "hostId")]
    pub host_id: Option<u32>,
    pub size: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxResources {
    pub devices: Option<Vec<LinuxDeviceCgroup>>,
    pub memory: Option<LinuxMemory>,
    pub cpu: Option<LinuxCpu>,
    pub pids: Option<LinuxPids>,
    #[serde(rename = "blockIO")]
    pub block_io: Option<LinuxBlockIo>,
    pub hugepage_limits: Option<Vec<LinuxHugepageLimit>>,
    pub network: Option<serde_json::Value>,
    /// cgroup v2 unified key/value map (`memory.max`, …).
    pub unified: Option<HashMap<String, String>>,
}

impl LinuxResources {
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxMemory {
    pub limit: Option<i64>,
    pub reservation: Option<i64>,
    pub swap: Option<i64>,
    pub kernel: Option<i64>,
    #[serde(rename = "kernelTCP")]
    pub kernel_tcp: Option<i64>,
    pub swappiness: Option<u64>,
    #[serde(rename = "disableOOMKiller")]
    pub disable_oom_killer: Option<bool>,
    pub use_hierarchy: Option<bool>,
    pub check_before_update: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxCpu {
    pub shares: Option<u64>,
    pub quota: Option<i64>,
    pub burst: Option<i64>,
    pub period: Option<u64>,
    pub realtime_runtime: Option<i64>,
    pub realtime_period: Option<u64>,
    pub cpus: Option<String>,
    pub mems: Option<String>,
    pub idle: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxPids {
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxBlockIo {
    pub weight: Option<u16>,
    pub leaf_weight: Option<u16>,
    pub weight_device: Option<Vec<LinuxWeightDevice>>,
    pub throttle_read_bps_device: Option<Vec<LinuxThrottleDevice>>,
    pub throttle_write_bps_device: Option<Vec<LinuxThrottleDevice>>,
    #[serde(rename = "throttleReadIOPSDevice")]
    pub throttle_read_iops_device: Option<Vec<LinuxThrottleDevice>>,
    #[serde(rename = "throttleWriteIOPSDevice")]
    pub throttle_write_iops_device: Option<Vec<LinuxThrottleDevice>>,
}

/// OCI `linux.resources.blockIO.weightDevice` entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxWeightDevice {
    pub major: i64,
    pub minor: i64,
    pub weight: Option<u16>,
    pub leaf_weight: Option<u16>,
}

/// OCI `linux.resources.blockIO.throttle*Device` entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxThrottleDevice {
    pub major: i64,
    pub minor: i64,
    pub rate: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxHugepageLimit {
    pub page_size: Option<String>,
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxDeviceCgroup {
    pub allow: Option<bool>,
    #[serde(rename = "type")]
    pub r#type: Option<String>,
    pub major: Option<i64>,
    pub minor: Option<i64>,
    pub access: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hooks {
    pub prestart: Option<Vec<Hook>>,
    pub create_runtime: Option<Vec<Hook>>,
    pub create_container: Option<Vec<Hook>>,
    pub start_container: Option<Vec<Hook>>,
    pub poststart: Option<Vec<Hook>>,
    pub poststop: Option<Vec<Hook>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hook {
    pub path: Option<String>,
    pub args: Option<Vec<String>>,
    pub env: Option<Vec<String>>,
    pub timeout: Option<i32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"{
        "ociVersion": "1.0.0",
        "process": {
            "args": ["true"],
            "cwd": "/"
        },
        "root": {
            "path": "rootfs"
        },
        "annotations": {
            "run.oci.test": "1",
            "run.oci.null": null
        }
    }"#;

    #[test]
    fn parse_minimal_spec() {
        let s = Spec::from_json(MINIMAL).expect("parse");
        assert_eq!(s.oci_version.as_deref(), Some("1.0.0"));
        assert_eq!(s.process.as_ref().unwrap().cwd.as_deref(), Some("/"));
        assert_eq!(s.annotation("run.oci.test"), Some("1"));
        assert_eq!(s.annotation("run.oci.null"), None);
        assert_eq!(s.annotation("missing"), None);
    }

    #[test]
    fn round_trip_preserves_args() {
        let s = Spec::from_json(MINIMAL).unwrap();
        let json = s.to_json().unwrap();
        let s2 = Spec::from_json(&json).unwrap();
        assert_eq!(
            s2.process.as_ref().unwrap().args.as_ref().unwrap()[0],
            "true"
        );
    }

    #[test]
    fn string_lists_accept_scalars() {
        let p = Process::from_json(r#"{"args": ["isatty", 0, true, null]}"#).expect("parse");
        assert_eq!(p.args.unwrap(), ["isatty", "0", "true", ""]);
        assert!(Process::from_json(r#"{"args": [["nested"]]}"#).is_err());
        assert!(
            Process::from_json(r#"{"env": null}"#)
                .unwrap()
                .env
                .is_none()
        );
    }

    #[test]
    fn linux_camel_case_mappings() {
        let j = r#"{
            "ociVersion": "1.0.0",
            "process": { "args": ["true"], "cwd": "/" },
            "root": { "path": "rootfs" },
            "linux": {
                "uidMappings": [{"containerID": 0, "hostID": 0, "size": 4294967295}],
                "gidMappings": [{"containerID": 0, "hostID": 0, "size": 4294967295}],
                "maskedPaths": ["/proc/acpi"]
            }
        }"#;
        let s = Spec::from_json(j).expect("parse");
        let linux = s.linux.as_ref().unwrap();
        assert_eq!(
            linux.uid_mappings.as_ref().unwrap()[0].size,
            Some(4294967295)
        );
        assert_eq!(
            linux.uid_mappings.as_ref().unwrap()[0].container_id,
            Some(0)
        );
        assert_eq!(linux.uid_mappings.as_ref().unwrap()[0].host_id, Some(0));
        assert_eq!(linux.masked_paths.as_ref().unwrap()[0], "/proc/acpi");
    }

    #[test]
    fn id_mapping_parses_oci_capital_id() {
        let j = r#"{
            "ociVersion": "1.0.0",
            "linux": {
                "uidMappings": [
                    {"containerID": 0, "hostID": 0, "size": 1000},
                    {"containerID": 1000, "hostID": 2000, "size": 1000}
                ]
            }
        }"#;
        let s = Spec::from_json(j).expect("parse");
        let maps = s.linux.as_ref().unwrap().uid_mappings.as_ref().unwrap();
        assert_eq!(maps[0].container_id, Some(0));
        assert_eq!(maps[0].host_id, Some(0));
        assert_eq!(maps[0].size, Some(1000));
        assert_eq!(maps[1].container_id, Some(1000));
        assert_eq!(maps[1].host_id, Some(2000));
        assert_eq!(maps[1].size, Some(1000));
    }

    #[test]
    fn oci_acronym_field_names() {
        let j = r#"{
            "ociVersion": "1.0.0",
            "linux": {
                "intelRdt": {"closID": "clos1"},
                "resources": {
                    "memory": {"kernelTCP": 1048576},
                    "blockIO": {
                        "weight": 500,
                        "leafWeight": 300,
                        "weightDevice": [{"major": 8, "minor": 0, "weight": 400, "leafWeight": 200}],
                        "throttleReadBpsDevice": [{"major": 8, "minor": 0, "rate": 1}],
                        "throttleWriteBpsDevice": [{"major": 8, "minor": 0, "rate": 2}],
                        "throttleReadIOPSDevice": [{"major": 8, "minor": 0, "rate": 3}],
                        "throttleWriteIOPSDevice": [{"major": 8, "minor": 0, "rate": 4}]
                    }
                }
            }
        }"#;
        let s = Spec::from_json(j).expect("parse");
        let linux = s.linux.as_ref().unwrap();
        assert_eq!(
            linux.intel_rdt.as_ref().unwrap().clos_id.as_deref(),
            Some("clos1")
        );
        let res = linux.resources.as_ref().unwrap();
        assert_eq!(res.memory.as_ref().unwrap().kernel_tcp, Some(1048576));
        let bio = res.block_io.as_ref().unwrap();
        assert_eq!(bio.weight, Some(500));
        assert_eq!(bio.leaf_weight, Some(300));
        let wd = &bio.weight_device.as_ref().unwrap()[0];
        assert_eq!(
            (wd.major, wd.minor, wd.weight, wd.leaf_weight),
            (8, 0, Some(400), Some(200))
        );
        assert_eq!(bio.throttle_read_bps_device.as_ref().unwrap()[0].rate, 1);
        assert_eq!(bio.throttle_write_bps_device.as_ref().unwrap()[0].rate, 2);
        assert_eq!(bio.throttle_read_iops_device.as_ref().unwrap()[0].rate, 3);
        assert_eq!(bio.throttle_write_iops_device.as_ref().unwrap()[0].rate, 4);

        let back = s.to_json().unwrap();
        for key in [
            "\"closID\"",
            "\"kernelTCP\"",
            "\"blockIO\"",
            "\"throttleReadIOPSDevice\"",
            "\"throttleWriteIOPSDevice\"",
        ] {
            assert!(back.contains(key), "{key} missing from {back}");
        }
    }
}
