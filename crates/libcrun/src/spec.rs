//! Default OCI runtime spec generation (`crun spec`).

/// Cgroup mode value matching C `CGROUP_MODE_UNIFIED`.
pub const CGROUP_MODE_UNIFIED: i32 = 1;

/// Build default OCI config.json text (`crun spec`).
///
/// `cgroup_unified` selects whether a cgroup namespace is included (unified hierarchy).
pub fn default_spec_json(root: bool, cgroup_unified: bool) -> String {
    build_spec_json(
        root,
        if cgroup_unified {
            CGROUP_MODE_UNIFIED
        } else {
            0
        },
    )
}

fn build_spec_json(root: bool, cgroup_mode: i32) -> String {
    let pts_gid = if root { ",\n\t\t\t\t\"gid=5\"\n" } else { "\n" };
    let user_ns = if root {
        ""
    } else {
        "\t\t\t{\n\t\t\t\t\"type\": \"user\"\n\t\t\t},\n"
    };
    let cgroup_ns = if cgroup_mode == CGROUP_MODE_UNIFIED {
        "\t\t\t{\n\t\t\t\t\"type\": \"cgroup\"\n\t\t\t},\n"
    } else {
        ""
    };

    // Keep structure aligned with src/libcrun/spec.c `spec_file`.
    format!(
        r#"{{
	"ociVersion": "1.0.0",
	"process": {{
		"terminal": true,
		"user": {{
			"uid": 0,
			"gid": 0
		}},
		"args": [
			"sh"
		],
		"env": [
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"TERM=xterm"
		],
		"cwd": "/",
		"capabilities": {{
			"bounding": [
				"CAP_AUDIT_WRITE",
				"CAP_KILL",
				"CAP_NET_BIND_SERVICE"
			],
			"effective": [
				"CAP_AUDIT_WRITE",
				"CAP_KILL",
				"CAP_NET_BIND_SERVICE"
			],
			"inheritable": [
			],
			"permitted": [
				"CAP_AUDIT_WRITE",
				"CAP_KILL",
				"CAP_NET_BIND_SERVICE"
			],
			"ambient": [
				"CAP_AUDIT_WRITE",
				"CAP_KILL",
				"CAP_NET_BIND_SERVICE"
			]
		}},
		"rlimits": [
			{{
				"type": "RLIMIT_NOFILE",
				"hard": 1024,
				"soft": 1024
			}}
		],
		"noNewPrivileges": true
	}},
	"root": {{
		"path": "rootfs",
		"readonly": true
	}},
	"hostname": "crun",
	"mounts": [
		{{
			"destination": "/proc",
			"type": "proc",
			"source": "proc"
		}},
		{{
			"destination": "/dev",
			"type": "tmpfs",
			"source": "tmpfs",
			"options": [
				"nosuid",
				"strictatime",
				"mode=755",
				"size=65536k"
			]
		}},
		{{
			"destination": "/dev/pts",
			"type": "devpts",
			"source": "devpts",
			"options": [
				"nosuid",
				"noexec",
				"newinstance",
				"ptmxmode=0666",
				"mode=0620"{pts_gid}			]
		}},
		{{
			"destination": "/dev/shm",
			"type": "tmpfs",
			"source": "shm",
			"options": [
				"nosuid",
				"noexec",
				"nodev",
				"mode=1777",
				"size=65536k"
			]
		}},
		{{
			"destination": "/dev/mqueue",
			"type": "mqueue",
			"source": "mqueue",
			"options": [
				"nosuid",
				"noexec",
				"nodev"
			]
		}},
		{{
			"destination": "/sys",
			"type": "sysfs",
			"source": "sysfs",
			"options": [
				"nosuid",
				"noexec",
				"nodev",
				"ro"
			]
		}},
		{{
			"destination": "/sys/fs/cgroup",
			"type": "cgroup",
			"source": "cgroup",
			"options": [
				"nosuid",
				"noexec",
				"nodev",
				"relatime",
				"ro"
			]
		}}
	],
	"linux": {{
		"resources": {{
			"devices": [
				{{
					"allow": false,
					"access": "rwm"
				}}
			]
		}},
		"namespaces": [
{user_ns}{cgroup_ns}			{{
				"type": "pid"
			}},
			{{
				"type": "network"
			}},
			{{
				"type": "ipc"
			}},
			{{
				"type": "uts"
			}},
			{{
				"type": "mount"
			}}
		],
		"maskedPaths": [
			"/proc/acpi",
			"/proc/asound",
			"/proc/kcore",
			"/proc/keys",
			"/proc/latency_stats",
			"/proc/timer_list",
			"/proc/timer_stats",
			"/proc/sched_debug",
			"/sys/firmware",
			"/sys/devices/virtual/powercap",
			"/proc/scsi"
		],
		"readonlyPaths": [
			"/proc/asound",
			"/proc/bus",
			"/proc/fs",
			"/proc/irq",
			"/proc/sys",
			"/proc/sysrq-trigger"
		]
	}}
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_spec_has_gid5_and_no_userns() {
        let s = default_spec_json(true, true);
        assert!(s.contains("gid=5"));
        assert!(!s.contains("\"type\": \"user\""));
        assert!(s.contains("\"type\": \"cgroup\""));
    }

    #[test]
    fn rootless_spec_has_userns() {
        let s = default_spec_json(false, false);
        assert!(s.contains("\"type\": \"user\""));
        assert!(!s.contains("gid=5"));
        assert!(!s.contains("\"type\": \"cgroup\"\n\t\t\t}"));
    }
}
