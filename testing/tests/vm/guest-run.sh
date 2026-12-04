#!/bin/sh
# Runs inside the x86_64 guest as root. Runs the binary-level suite against
# rustrun (built elsewhere, copied in) and against the upstream crun 1.30.1
# reference binary, in several legs, because some tests only run (instead of
# skipping) in a particular environment:
#
#   root      full suite, root, cgroupfs manager, stdout is a pipe
#   pty       the TTY-driven files, root, each test under `script` (real PTY)
#   systemd   the cgroup/start/update files with CGROUP_MANAGER=systemd
#   selinux   process-selinux-label from an unconfined_t caller
#   v1        full suite on a guest booted with cgroup v1 (run after the reboot)
#   rootless  full suite as the unprivileged `fedora` user, delegated cgroup
#
# Logs go to /home/fedora/results/<runtime>[-<leg>].log and a `status` file
# records start, <runtime>_<leg>_exit= lines, and finished.
set -u
# Under systemd (systemd-run) HOME is unset; the harness expects it.
export HOME=/root
export PATH=/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

REPO=${REPO:-/home/fedora/crun}
RES=${RES:-/home/fedora/results}
INNER=./tests/run-rust-tests-docker-inner.sh
RUSTRUN=${RUSTRUN:-$REPO/target/debug/rustrun}
ORACLE=${ORACLE:-/home/fedora/oracle/crun-1.30.1}
ORACLE_VERSION=1.30.1
PTY_FILES="tests/test_terminal.py tests/test_tty.py tests/test_exec.py tests/test_detach.py"
SYSTEMD_FILES="tests/test_cgroup_setup.py tests/test_start.py tests/test_cgroup_resources.py tests/test_update.py tests/test_resources.py"
LEGS="${LEGS:-root pty systemd selinux rootless}"

mkdir -p "$RES"
cd "$REPO/testing" || exit 1

export CRUN_RS_FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd,criu}"
export CRUN_PREBUILT_RUSTRUN="$RUSTRUN"

echo "started $(date -u)" > "$RES/status"

# The checkpoint tests write these and remove them only when the test passes;
# CRIU reads them for every later dump/restore (annotation file, then crun.conf,
# then runc.conf), so one runtime's failure would change the next one's results.
clean_criu_configs() {
  rm -f /etc/criu/annotation.conf /etc/criu/crun.conf /etc/criu/runc.conf
}

# leg <runtime-tag> <leg>
leg() {
  tag="$1"
  name="$2"
  clean_criu_configs
  case "$tag" in
    rustrun) oracle=0 ;;
    *) oracle=1 ;;
  esac
  log="$RES/$tag.log"
  [ "$name" = root ] || log="$RES/$tag-$name.log"
  run_inner() {
    if [ "$oracle" = 1 ]; then
      CRUN_ORACLE=1 CRUN_ORACLE_BIN="$ORACLE" CRUN_ORACLE_VERSION="$ORACLE_VERSION" \
        "$INNER" "$@"
    else
      env -u CRUN_ORACLE "$INNER" "$@"
    fi
  }
  case "$name" in
    root)
      run_inner --all > "$log" 2>&1
      ;;
    pty)
      # One invocation per file: the inner harness stops at the first file with a
      # failure, which would hide every later TTY file.
      : > "$log"
      rc=0
      for f in $PTY_FILES; do
        CRUN_TEST_PTY=1 run_inner "$f" >> "$log" 2>&1 || rc=1
      done
      (exit $rc)
      ;;
    systemd)
      # One invocation per file (the inner harness stops at the first failing file).
      : > "$log"
      rc=0
      for f in $SYSTEMD_FILES; do
        CGROUP_MANAGER=systemd run_inner "$f" >> "$log" 2>&1 || rc=1
      done
      # annotation-systemd-force-cgroup-v1 needs a v1 `name=systemd` hierarchy at
      # /sys/fs/cgroup/systemd on the v2 host; provide it for that one test only.
      if [ ! -e /sys/fs/cgroup/systemd ]; then
        mkdir /sys/fs/cgroup/systemd &&
          mount -t cgroup -o none,name=systemd cgroup /sys/fs/cgroup/systemd
        CGROUP_MANAGER=systemd RUN_TESTS=annotation-systemd-force-cgroup-v1 \
          run_inner tests/test_cgroup_setup.py >> "$log" 2>&1 || rc=1
        umount /sys/fs/cgroup/systemd
        rmdir /sys/fs/cgroup/systemd
      fi
      (exit $rc)
      ;;
    selinux)
      # The label test needs a caller already in the unconfined domain: a unit
      # started by systemd runs as unconfined_service_t, which may not transition.
      # (the unit stdout goes through /tmp: init_t may not open files under /home)
      tmplog="/tmp/selinux-$tag.$$.log"
      rm -f "$tmplog"
      systemd-run --wait --collect \
        -p SELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0 \
        -p StandardOutput="file:$tmplog" -p StandardError="file:$tmplog" \
        -E HOME=/root \
        -E OCI_RUNTIME="$(if [ "$oracle" = 1 ]; then echo "$ORACLE"; else echo "$RUSTRUN"; fi)" \
        /bin/sh -c "cd $REPO/testing && RUN_TESTS=process-selinux-label python3 tests/test_linux_features.py" > /dev/null 2>&1
      rc=$?
      cp "$tmplog" "$log"
      rm -f "$tmplog"
      (exit $rc)
      ;;
    v1)
      # Same as the root leg; only meaningful when the guest booted with the
      # legacy/hybrid cgroup hierarchy (see docs/TEST-ENVIRONMENT.rst).
      run_inner --all > "$log" 2>&1
      ;;
    rootless)
      runtime="$RUSTRUN"
      [ "$oracle" = 1 ] && runtime="$ORACLE"
      # The unit opens its stdout as `fedora` (SELinux allows that under /tmp, not
      # under the results directory); copy the log afterwards.
      # Not pre-created: a root-owned file in sticky /tmp cannot be opened by
      # `fedora` (fs.protected_regular), systemd creates it for the unit's user.
      tmplog="/tmp/rootless-$tag.$$.log"
      rm -f "$tmplog"
      systemd-run --wait --collect --uid=fedora --gid=fedora -p Delegate=yes \
        -p StandardOutput="file:$tmplog" -p StandardError="file:$tmplog" \
        -E REPO="$REPO" -E OCI_RUNTIME="$runtime" \
        /bin/sh /home/fedora/rootless-leg.sh > /dev/null 2>&1
      rc=$?
      cp "$tmplog" "$log"
      rm -f "$tmplog"
      (exit $rc)
      ;;
  esac
  rc=$?
  clean_criu_configs
  echo "${tag}_${name}_exit=$rc" >> "$RES/status"
}

RUNTIMES="${RUNTIMES:-rustrun oracle-1.30.1}"
for name in $LEGS; do
  for rt in $RUNTIMES; do
    leg "$rt" "$name"
  done
done

echo "finished $(date -u)" >> "$RES/status"
