====================================================
Test environment for the binary-level suite
====================================================

This page records how the binary-level suite (``tests/test_*.py``, run through
``OCI_RUNTIME=<binary>``) is run, what had to change in the environment to make
it run, and what the results can and cannot prove. It also explains how to
reproduce the runs. For where this page sits among the other documents, see
`docs/index.rst <index.rst>`_.

Who this is for: anyone who wants to repeat the parity measurements, or who
needs to know why a test was skipped or failed in a particular environment.

.. contents:: On this page
   :local:
   :depth: 2


Ground rules
============

* The frozen test files (``tests/test_*.py``, ``tests/tests_libcrun_*.c``) are
  **not** edited. Only the runner scripts (``tests/run-rust-tests-docker*.sh``
  and the harness in ``tests/vm/``) and the build files they depend on changed.
* The reference binary is the **standard upstream** crun 1.30.1 release, x86-64.
  Distribution packages (Fedora and others) are not used as the reference.
* There is no gcc and no C build of crun on the Mac. C tooling runs only inside
  the guest and the container, where the harness installs it for the tests'
  own ``tests/init``.


Where the files are
===================

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - File or directory
     - Role
   * - ``tests/vm/start-vm.sh``
     - Boots the Fedora 41 x86-64 guest under QEMU.
   * - ``tests/vm/start-vm-ubuntu.sh``
     - Boots the Ubuntu 24.04 x86-64 guest for the AppArmor leg.
   * - ``tests/vm/cloud-init/``
     - cloud-init templates. The SSH public key is inserted when the VM starts.
   * - ``tests/vm/guest-run.sh``
     - Runs every leg inside the guest, for rustrun and the 1.30.1 oracle.
   * - ``tests/vm/rootless-leg.sh``
     - The rootless leg, run as the unprivileged ``fedora`` user.
   * - ``tests/vm/apparmor-leg.sh``
     - The AppArmor leg, run inside the Ubuntu guest.
   * - ``tests/vm/crun-test-bpf.te``
     - SELinux policy module the Fedora guest needs (item 10 and item 14).
   * - ``tests/vm/checksums/``
     - Checksums for the CRIU source, the CRIU binary and the guest images.
   * - ``tests/run-rust-tests-docker.sh``
     - The container runner for the same suite (the container path below).
   * - ``.oracle/``
     - **Not committed.** Holds the reference binary, the guest images, SSH keys,
       disks and console logs. ``.gitignore`` excludes it.

The guest scripts are committed so the procedure can be found and rerun. The
secrets and large files they need stay in ``.oracle/``.


Two ways to run the suite
=========================

1. Container (``tests/run-rust-tests-docker.sh``), x86-64 under emulation
-------------------------------------------------------------------------

* Base image ``fedora:41``, platform ``linux/amd64`` (``CRUN_DOCKER_PLATFORM``).
  On an Apple Silicon Mac that is x86-64 emulation, not a native kernel.
* Limitation seen: the emulated environment reports ``mount_setattr: Function not
  implemented``, and the upstream reference fails 75 tests there. This is an
  emulation artifact. **Results from this container are not a valid reference
  comparison.**

2. x86-64 QEMU guest (the reference environment)
------------------------------------------------

The whole suite runs inside a real x86-64 Fedora 41 kernel, booted by QEMU, so
the kernel is the one the tests expect. Nothing is installed on the Mac.

Layout of the local state (all under the gitignored ``.oracle/``):

* ``.oracle/crun-1.30.1-linux-amd64``: the upstream 1.30.1 static x86-64 binary.
  Verified against the release ``CHECKSUMS`` (SHA-256 matches). The GPG signature
  is checked as described in item 24. The Docker runner looks for it at this path
  by default (``CRUN_ORACLE_BIN``).
* ``.oracle/Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2``: the Fedora 41 x86-64
  cloud image. Its SHA-256 is
  ``6205ae0c524b4d1816dbd3573ce29b5c44ed26c9fbc874fbe48c41c89dd0bac2``, which
  matches Fedora's checksum file (``tests/vm/checksums/``). The first download was
  aborted at about 460 MB and resumed with ``curl -C -``.
* ``.oracle/vm/``: the VM working directory. The start scripts write the disk
  overlays, the rendered cloud-init files, the console logs and the SSH key here.
* ``.oracle/noble-server-cloudimg-amd64.img``: the Ubuntu 24.04 x86-64 cloud image,
  used only for the AppArmor leg.

``tests/vm/start-vm.sh`` runs inside a native arm64 Fedora container. It installs
``qemu-system-x86-core``, ``qemu-img``, ``genisoimage`` and ``openssh-clients``,
creates a qcow2 overlay on the base image and resizes it to 40 GB. It builds a
cloud-init NoCloud seed ISO (``genisoimage -volid cidata -joliet -rock``) and
starts ``qemu-system-x86_64 -machine pc -cpu max -accel tcg,thread=multi -smp 4
-m 4096``, with SSH forwarded to ``localhost:2222`` inside the container. There is
no ``/dev/kvm`` here, so this is TCG (software emulation). It is slow but correct.

Reaching the guest from the host goes through the container:

.. code-block:: console

   $ docker exec -it crun-vm ssh -i /work/.oracle/vm/id_ed25519 \
       -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
       -p 2222 fedora@localhost

The rustrun binary is built in an amd64 Fedora container (about 3.5 minutes) and
copied into the guest. Building it inside the guest under TCG is much slower.


Reproducing the guest runs
==========================

This is the procedure behind the results in `Results recorded`_. Each step names
the file that does the work. Run one guest job at a time (item 4).

1. Get the reference binary
---------------------------

Download the 1.30.1 release files into ``.oracle/``:

.. code-block:: console

   $ mkdir -p .oracle && cd .oracle
   $ curl -fLO https://github.com/containers/crun/releases/download/1.30.1/crun-1.30.1-linux-amd64
   $ curl -fLO https://github.com/containers/crun/releases/download/1.30.1/CHECKSUMS
   $ curl -fLO https://github.com/containers/crun/releases/download/1.30.1/CHECKSUMS.asc
   $ grep ' crun-1.30.1-linux-amd64$' CHECKSUMS | shasum -a 256 -c -

The line in ``CHECKSUMS`` for ``crun-1.30.1-linux-amd64`` must report ``OK``. The
file ``CHECKSUMS.asc`` is a signature over ``CHECKSUMS``, made with the
maintainer key listed in the repository's ``crun.keyring``. Item 24 records how
that signature was checked.

2. Get the guest images
-----------------------

* Fedora 41 x86-64 cloud image ``Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2``
  (from a Fedora mirror, for example ``releases/41/Cloud/x86_64/images/``). Check
  it against the signed Fedora checksum file kept in ``tests/vm/checksums/``.
* Ubuntu 24.04 (noble) x86-64 cloud image ``noble-server-cloudimg-amd64.img``,
  from Ubuntu's cloud image site. Check it against that release's ``SHA256SUMS``.
  The line used is kept in ``tests/vm/checksums/``.

Place both files in ``.oracle/``. The start scripts take their paths from
``BASE`` (see the variables table below), and default to ``.oracle/``.

3. Create the SSH key
---------------------

.. code-block:: console

   $ ssh-keygen -t ed25519 -N "" -f .oracle/vm/id_ed25519 -C crun-test-vm

The start scripts refuse to run without ``.oracle/vm/id_ed25519.pub``. They read
the public key and insert it into the cloud-init templates in
``tests/vm/cloud-init/`` when they start a VM, so no key is stored in the
repository.

4. Start the container and the Fedora guest
-------------------------------------------

Start a Fedora arm64 container named ``crun-vm`` with the repository mounted at
``/work``. For example:

.. code-block:: console

   $ docker run -d --name crun-vm --platform linux/arm64 \
       -v "$PWD":/work fedora:41 sleep infinity
   $ docker exec -d crun-vm sh /work/tests/vm/start-vm.sh

The exact flags used on the reference machine are not recorded in the
repository; the example shows the mount the scripts rely on. ``start-vm.sh``
takes ``REPO``, ``ORACLE_DIR``, ``VMDIR``, ``BASE`` and ``TEMPLATES`` from the
environment, with the defaults shown in the variables table.

The first boot takes several minutes under TCG. Wait for SSH on ``localhost:2222``
inside the container (see `Two ways to run the suite`_).

5. Copy the source and the binaries into the guest
--------------------------------------------------

The guest scripts expect this layout (their defaults; each path can be overridden,
see the variables table):

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - Guest path
     - Contents
   * - ``/home/fedora/crun``
     - A copy of the source tree, without ``.git``, ``target/`` and ``.oracle/``
   * - ``/home/fedora/crun/target/debug/rustrun``
     - rustrun, built in the amd64 container. Built here because building under
       TCG is much slower.
   * - ``/home/fedora/oracle/crun-1.30.1``
     - The 1.30.1 reference binary
   * - ``/home/fedora/guest-run.sh``
     - ``tests/vm/guest-run.sh``
   * - ``/home/fedora/rootless-leg.sh``
     - ``tests/vm/rootless-leg.sh``

``tests/init`` must be built for x86-64 inside the guest or copied from it. Item 1
explains why the harness checks its ELF machine type.

6. Run the legs as a transient system unit
------------------------------------------

Start the harness through ``systemd-run`` as root, with a unit name that has not
been used before (item 8 and the lesson recorded in the TODO: a reused unit name
fails with "already loaded"):

.. code-block:: console

   $ sudo systemd-run --unit=legs-r1 /bin/sh /home/fedora/guest-run.sh

Select legs or runtimes with environment variables:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Variable
     - Effect
   * - ``LEGS``
     - Space-separated subset of ``root pty systemd selinux rootless``. The default
       runs all five. The ``v1`` leg is run on request (item 26).
   * - ``RUNTIMES``
     - Subset of ``rustrun oracle-1.30.1``. The default runs both.

Progress is recorded in ``/home/fedora/results/status``. Each leg writes its log
to ``/home/fedora/results/<runtime>[-<leg>].log``, and each finishes with a line of
the form ``rustrun_root_exit=0``.

7. The Ubuntu AppArmor leg
--------------------------

The AppArmor tests need an AppArmor kernel, which Fedora does not have (item 30).

1. Start the Ubuntu guest from the same container with ``tests/vm/start-vm-ubuntu.sh``.
   It listens on ``localhost:2223`` inside the container and logs in as ``ubuntu``.
2. Copy the source tree (without ``tests/libcrun``), the **x86-64** ``tests/init``
   taken from the Fedora guest, the Fedora-built rustrun, and the 1.30.1 binary.
3. Run ``tests/vm/apparmor-leg.sh <binary>`` in the Ubuntu guest.

Both binaries pass the three tests there. They are not skipped.

8. Variables for the start scripts
----------------------------------

.. list-table::
   :header-rows: 1
   :widths: 25 40 35

   * - Variable
     - Default
     - Used by
   * - ``REPO``
     - ``/work``
     - All start scripts. Where the repository is mounted in the container.
   * - ``ORACLE_DIR``
     - ``$REPO/.oracle``
     - All start scripts.
   * - ``VMDIR``
     - ``$ORACLE_DIR/vm``
     - All start scripts. VM disks, rendered cloud-init and logs.
   * - ``BASE``
     - ``$ORACLE_DIR/Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2``
     - ``start-vm.sh``. The Ubuntu script uses ``$ORACLE_DIR/noble-server-cloudimg-amd64.img``.
   * - ``TEMPLATES``
     - ``$REPO/tests/vm/cloud-init``
     - All start scripts.

The guest scripts take ``REPO``, ``RES``, ``RUSTRUN`` and ``ORACLE`` from the
environment, with the guest paths shown in step 5 as defaults.


Problems found and how they were fixed
======================================

The numbered items below are ordered by when they were found. Several are
product defects that the extra environments exposed. Others are environment
problems that had to be fixed before the results meant anything.

1. **``tests/init`` was an arm64 binary.** The Python suite runs ``tests/init`` as
   the container init. Copying the workspace from the Mac brought an aarch64 ELF
   (``e_machine`` 0xb7). Under the guest it ran through ``qemu-aarch64-static``,
   silently changing behavior. Fixed in the harness: it compares the ELF machine
   (``od -An -tx1 -j18 -N1``, ``3e`` for x86-64, ``b7`` for aarch64) and rebuilds
   when they differ. **All earlier amd64 container results and the first guest run
   were invalid because of this.**

2. **``configure.ac`` pointed at a removed path.** ``AC_CONFIG_SRCDIR`` named
   ``crates/crun/src/main.rs``, but the product binary is ``crates/rustrun``. Any
   ``./configure`` run (including the harness rebuild of ``tests/init``) failed.
   Fixed to ``crates/rustrun/src/main.rs``.

3. **Pipefail in the harness.** With ``set -o pipefail``, the ``tests/init`` ELF
   check failed silently when ``tests/init`` was missing, which exited the harness
   with no message. Fixed with ``|| true`` on that pipeline.

4. **Overlapping guest runs.** Two harness runs at once rewrote the same
   ``build-aux/`` and ``config.status`` and broke each other. Only one run may be
   active at a time. Check with ``pgrep -fa "[g]uest-run"`` before launching.

5. **TTY.** ``docker run -t`` did not give the tests a real TTY (``os.isatty(1)``
   stayed 0). ``CRUN_TEST_PTY=1`` runs each test under ``script`` for a real PTY.

6. **Sandbox process limits (host side).** Background ``nohup ... &`` jobs started
   from the host shell were killed. The guest run is started with
   ``sudo setsid nohup ... &`` through SSH, which survives.

7. **Hung CRIU checkpoint under TCG.** In ``tests/test_checkpoint_restore.py``, a
   ``rustrun checkpoint --pre-dump`` stayed in ``criu swrk`` for more than 13
   minutes inside the VM (the ``memhog 10`` helper was still alive). It was killed
   by hand. Whether the upstream oracle hangs the same way is not yet known. The
   harness now has a per-test timeout (below) so one hang cannot stall the run.

8. **Launch the guest job as a transient system unit.** Run
   ``sudo systemd-run --unit=<name> /bin/sh /home/fedora/guest-run.sh``. An
   SSH-session background job is killed when logind removes the user slice. Pass
   the script to ``/bin/sh`` explicitly: executing it directly from the unit failed
   with 203/EXEC (permission denied). Under systemd ``HOME`` is unset, so
   ``guest-run.sh`` exports ``HOME=/root``.

9. **``/home/fedora`` must be traversable (``chmod o+x /home/fedora``).** The
   user-namespace mount tests run container processes as mapped uids that cannot
   walk into a ``0700`` home directory, giving ``Permission denied``. The upstream
   oracle fails the same way before the fix.

10. **SELinux (Enforcing) blocks the eBPF device filter handed to systemd.** The
    Fedora 41 policy has no rule letting ``init_t`` run BPF programs loaded by an
    unconfined domain, so systemd logs ``bpf-foreign: Failed to create foreign BPF
    program: Permission denied`` (AVC ``denied { prog_run } scontext=init_t
    tclass=bpf``, hidden by ``dontaudit`` until ``semodule -DB``). All four
    ``bpf-devices-*`` tests then skip with "eBPF device filter not supported", on
    the upstream oracle as well. SELinux stays Enforcing. The local policy module
    ``tests/vm/crun-test-bpf.te`` allows exactly that access:

    .. code-block:: console

       $ checkmodule -M -m -o m.mod crun-test-bpf.te
       $ semodule_package -o m.pp -m m.mod
       $ sudo semodule -i m.pp

    This needs the ``checkpolicy`` package.

11. **systemd scope creation is asynchronous.** ``StartTransientUnit`` returns a
    job path before the unit exists. rustrun now subscribes to ``JobRemoved`` first
    and waits for its own job before reading the pid's cgroup (and before returning
    from scope removal). Without that wait the pid still sat in the caller's cgroup,
    and a later cgroup kill took the harness down.

12. **``bpf(2)`` command numbers.** ``BPF_PROG_GET_FD_BY_ID`` is 13 and
    ``BPF_PROG_QUERY`` is 16 (``enum bpf_cmd``); rustrun had 14 and 17
    (``BPF_MAP_GET_FD_BY_ID``, ``BPF_RAW_TRACEPOINT_OPEN``). A unit test now pins
    the numbers.

13. **Handshake file race.** Peers poll for ``init-pid`` and ``create-error`` and
    read them as soon as they exist. They were written as create-then-write, so a
    reader could see an empty file (the errors ``invalid init-pid`` and
    ``recv mount fd count: unexpected EOF``, in about 40 % of ``domainname`` runs
    under TCG). They are now published atomically (temp file plus rename).

14. **SELinux blocks CRIU's helper tools.** CRIU runs ``ip addr/route/rule save`` and
    ``iptables-save`` with stdout redirected to a file in the image directory. The
    Fedora policy denies ``ifconfig_t`` and ``iptables_t`` write access to
    ``user_home_t`` (the suite lives under ``/home/fedora``), so the network images
    came out empty and restore failed with ``Magic mismatch``. The local module
    ``tests/vm/crun-test-bpf.te`` (v1.1) adds ``allow {ifconfig_t iptables_t}
    user_home_t:file { write append ioctl getattr };``. SELinux stays Enforcing.

15. **Upstream CRIU 4.3.1 is required.** The distribution CRIU is too old for the
    page-server test (``>= 40300``). The guest uses the upstream 4.3.1 release built
    from source. The checksums are in ``tests/vm/checksums/``
    (``criu-4.3.1.tar.gz.sha256`` and ``criu.sha256``).

16. **rust-criu socket handling (vendored fix in ``third_party/rust-criu``).** The
    swrk socketpair is now ``SOCK_CLOEXEC`` with only the child end made
    inheritable, and the parent end is closed before ``criu.wait()``. Before, a
    leaked descriptor kept the CRIU service alive after ``PRE_DUMP`` and
    ``checkpoint --pre-dump`` hung forever.

17. **``waitpid(None)`` is not "any child".** In rustix it is ``wait4(0)`` (own
    process group). A restored init is a child in another group, so the restore
    reaper never saw it. ``libcrun-sys`` now uses ``rustix::process::wait`` for
    "any child".

18. **``std::fs`` opens are ``O_CLOEXEC``.** Descriptors for external namespaces
    handed to CRIU (``--inherit-fd``) must survive exec;
    ``collect_namespace_inherit_fds`` now clears ``FD_CLOEXEC``.

19. **Checkpoint behaviour gaps (found by the suite, not by the environment).**
    Pre-dump needs ``track_mem`` plus the relative ``--parent-path`` validation of
    C; restore applies the mount restrictions in a ``post-restore`` hook; a failed
    restore removes the cgroup it created (C ``fail:`` path).

20. **``run --detach`` returned before the init had exec'd.** Under TCG the forked
    init can be descheduled between reading ``exec.fifo`` and the final exec, so a
    caller reading ``/proc/<pid>/cmdline`` (or checkpointing) right after
    ``run --detach`` saw the runtime instead of the container command (about 1 run
    in 8 of the checkpoint file). C has the same window but its parent has more
    work left. rustrun now waits (bounded, 5 s) until ``/proc/<pid>/exe`` changes
    before ``run --detach`` returns.

21. **The test files are newer than the 1.30.1 oracle.** Some tests exercise
    features added after 1.30.1, so the oracle fails them; rustrun is held to the
    tests, not to the oracle, for those.

22. **User-namespace containers used ``chroot`` instead of ``pivot_root``.** A
    chrooted process cannot create a user namespace, so
    ``mount-add-mounts-nested-userns[-mountns]`` (container ``unshare(CLONE_NEWUSER)``)
    failed with ``EPERM`` and the test skipped itself ("cannot create a nested user
    namespace"). C always pivots when there is a mount namespace. rustrun now pivots
    and falls back to ``chroot`` only when the kernel refuses the pivot (``EINVAL``
    or ``EPERM``, nested Docker or OrbStack). ``--no-pivot`` in a user namespace is
    unchanged.

23. **``hugepageLimits`` were never written.** ``hugetlb.<size>.max`` (and
    ``.rsvd.max`` when present; ``limit_in_bytes`` on cgroup v1) is now written like
    C ``write_hugetlb_resources``. ``cgroup-resources-hugetlb-limits`` failed on
    rustrun (``hugetlb.2MB.max`` stayed ``max``). The oracle also fails that test,
    but earlier for a different reason (1.30.1 predates the ``.rsvd.max`` check).

24. **The upstream oracle binary was verified.** ``crun-1.30.1-linux-amd64``
    (SHA-256 ``86d1e6a0e769…c346a0``) has a good detached signature (``.asc`` from
    the release page) by Giuseppe Scrivano, primary key ``AC40 4C1C 0BF7 35C6 3FF4
    D562 263D 6DF2 E163 E1EA``, checked against the repository's ``crun.keyring``
    (``gpg --import crun.keyring`` first; the file is a listing plus armored blocks,
    not a binary keyring). The guest copy has the same hash.

25. **The guest ``/tmp`` is a 2 GB tmpfs.** Leaked CRIU test containers
    (``/init memhog 10``) and large ``strace`` outputs filled it and produced
    ``ENOSPC`` flakes (one was mistaken for CP.9). Before a long run: ``ls /tmp``,
    kill stray ``memhog`` processes, remove old logs. Unit output files and scripts
    for the legs live in ``/tmp``.

26. **Legs and how each one is launched** (``tests/vm/guest-run.sh``; ``LEGS=`` and
    ``RUNTIMES=`` select a subset):

    * ``root``: ``--all`` through the inner harness (cgroupfs manager).
    * ``pty``: one invocation per TTY test file under ``script`` (the harness stops
      at the first file with a failure, which hid every later file).
    * ``systemd``: ``CGROUP_MANAGER=systemd``, one invocation per file for the same
      reason, plus ``annotation-systemd-force-cgroup-v1`` run on its own after
      mounting a v1 ``name=systemd`` hierarchy at ``/sys/fs/cgroup/systemd`` (the
      test needs that path to exist on a v2 host; it is mounted and removed by the
      script).
    * ``selinux``: ``process-selinux-label`` under ``systemd-run -p
      SELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0``. A unit started by
      systemd runs as ``unconfined_service_t``, which may not transition to the
      label the test asks for, and the oracle skips it there.
    * ``rootless``: ``systemd-run --uid=fedora --gid=fedora -p Delegate=yes`` running
      ``rootless-leg.sh``. Unit output must go to a file under ``/tmp`` that is
      **not** pre-created as root (``fs.protected_regular`` in a sticky directory
      makes it unwritable for ``fedora``; the results directory is blocked by
      SELinux). The log is copied afterwards.
    * ``v1``: same as ``root``, only meaningful after booting the guest with
      ``grubby --update-kernel=ALL --args="systemd.unified_cgroup_hierarchy=0
      SYSTEMD_CGROUP_ENABLE_LEGACY_FORCE=1"`` and rebooting (hybrid hierarchy).
      Revert with ``grubby --remove-args=…`` and reboot. The guest reboots fine
      (QEMU runs without ``-no-reboot``); wait about 2 minutes for SSH.

27. **Root legs are started as transient units** (``systemd-run --wait --collect -p
    StandardOutput=file:/tmp/x``), with scripts run through ``/bin/sh`` because
    SELinux blocks executing a script directly from ``/tmp``.

28. **Product defects the extra legs found** (all fixed): rootless ``oomScoreAdj``
    written twice; ``mknod`` failure during device precreation aborting the
    container (C ignores per-device failures); ``setns`` into a user namespace must
    come first; a spurious stderr warning that broke ``sysctl`` output; cgroup
    creation denied rootless (C ``can_ignore_cgroup_enter_errors``); Rust std
    aborting on an ``OwnedFd`` whose number ``close_range`` already closed (the
    child now only marks inherited descriptors close-on-exec); systemd resource
    errors being swallowed (C ``fail_destroy``); the systemd scope path never
    enabling controllers along its path (C ``systemd_finalize`` →
    ``enable_controllers``; visible only when a controller such as ``hugetlb`` was
    not yet enabled in ``system.slice``).

29. **cgroup v1 and hybrid support was incomplete** and was only visible on the
    hybrid guest: the process was not placed in every hierarchy of
    ``/proc/self/cgroup``, the container's per-controller mounts used the wrong
    sub-path (the child mounts before the parent enters the cgroup),
    ``devices``, ``net_cls`` and ``net_prio`` writers were missing,
    ``memory.disableOOMKiller`` was never parsed (serde ``camelCase`` turns
    ``disable_oom_killer`` into ``disableOomKiller``, the OCI key is
    ``disableOOMKiller``), CRIU did not treat the v1 hierarchies as external mounts
    (C ``checkpoint_cgroup_v1_mount`` and ``restore_cgroup_v1_mount``) so every dump
    failed with ``doesn't have a proper root mount``, and the "cgroup v1 is
    deprecated" warning went to stderr instead of the (hidden by default) warning
    log.

30. **AppArmor needs a second guest.** Fedora's kernel has no AppArmor, so the three
    ``process-apparmor-profile*`` tests always skip there. They run in an Ubuntu
    24.04 x86-64 guest (``noble-server-cloudimg-amd64.img``, SHA-256
    ``04e8f246…b6c94``, matching Ubuntu's ``SHA256SUMS``; the GPG signature of
    ``SHA256SUMS`` was not checked) booted by ``tests/vm/start-vm-ubuntu.sh`` in the
    same ``crun-vm`` container (TCG, 2 vCPU, 3 GB, SSH on ``localhost:2223``, user
    ``ubuntu``, same key). Setup and the commands are in step 7 of the reproduction
    section. Both the oracle and rustrun pass all three tests there (not skips).
    Ubuntu sets ``kernel.apparmor_restrict_unprivileged_userns=1`` and a 0750 home
    directory. The latter exposed a product defect: after ``unshare(CLONE_NEWUSER)``
    the container init wrote ``userns-wait`` through a **path** under the state
    directory, and a path walk through a directory owned by an unmapped id fails
    (``EACCES``). The init now uses the state directory fd it opened before the clone
    (as C does with its sync socket).

31. **Flakes are measured against the oracle with a loop, not a single run.** A rare
    failure is only meaningful next to the oracle's rate on the same guest. Run one
    test many times as root from ``/home/fedora/crun`` (``mount --make-rshared /``
    first, like the harness), with
    ``PYTHONPATH=tests OCI_RUNTIME=<binary> INIT=tests/init RUN_TESTS=<name>
    python3 tests/<file>.py``, and keep the TAP log of each failure.
    ``checkpoint-restore`` this way: oracle 0/1500, rustrun 3/1500 (``first_cmdline``
    empty or still the runtime's), and 1500/1500 after the ``start`` fix (open items,
    CP.9). ``checkpoint-restore-with-runc-config`` fails on every run on the 1.30.1
    oracle (it does not hand ``/etc/criu/runc.conf`` to CRIU), so that one only
    measures rustrun. Under TCG, ``pkill -f <pattern>`` over ``ssh`` also matches the
    remote shell whose command line contains the pattern; anchor it
    (``pkill -f "^sh /tmp/loop"``).

32. **CRIU configs leak from one runtime's legs into the next.** The checkpoint tests
    write ``/etc/criu/annotation.conf``, ``crun.conf`` and ``runc.conf`` and remove
    them only when the test passes. CRIU reads them for every later dump and restore:
    the file named by the ``org.criu.config`` annotation, else ``crun.conf``, else
    ``runc.conf``. The 1.30.1 oracle fails ``checkpoint-restore-with-annotation-config``
    and leaves all three behind. The next ``checkpoint-restore-with-runc-config`` (the
    oracle's or rustrun's) then dumps with ``crun.conf`` (``log-file=test-crun.log``)
    and fails with ``log file not found: …/runc-dump.log``. This was the intermittent
    runc-config failure in the full root legs. It is reproduced every time by running
    the oracle's test before rustrun's, and C's precedence is the same.
    ``guest-run.sh`` now deletes those three files before and after every leg
    (``clean_criu_configs``). The same change removed a stray copy of the v1
    ``name=systemd`` block that sat above the script's ``#!/bin/sh`` line and ran,
    half-defined, at the start of every run.


Harness changes (runner scripts and build files)
================================================

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Change
     - Why
   * - Fail on any ``^not ok `` TAP line
     - The Python runner always exits 0, so failures were hidden
   * - ``CRUN_TEST_PTY=1`` runs each test under ``script``
     - Gives a real PTY for TTY-gated tests
   * - ``CRUN_TEST_TTY=1`` passes ``docker -t`` (opt-in)
     - Interactive terminal runs only
   * - ``CRUN_ORACLE=1`` with ``CRUN_ORACLE_BIN`` and ``CRUN_ORACLE_VERSION``
     - Runs the same suite against the reference binary, with a version check
   * - ``CRUN_DOCKER_PLATFORM`` (default ``linux/amd64``)
     - x86-64 reference
   * - ``tests/init`` ELF machine check
     - Prevents a foreign-arch init from being used
   * - ``CRUN_TEST_TIMEOUT`` (default 1200 s) per test file, via ``timeout -k 60``
     - A hung test is recorded as ``not ok`` and its children are killed, instead
       of stalling the run
   * - CRIU enabled by default (``seccomp,systemd,criu``)
     - Lets the CRIU tests run instead of skipping
   * - ``guest-run.sh`` deletes ``/etc/criu/{annotation,crun,runc}.conf`` around
       every leg
     - A failed checkpoint test's leftover config changed the next runtime's CRIU
       runs (item 32)
   * - ``configure.ac`` ``AC_CONFIG_SRCDIR`` set to ``crates/rustrun``
     - Makes ``./configure`` work again


Results recorded (binary-level suite, ``--all``)
================================================

.. list-table::
   :header-rows: 1
   :widths: 12 22 30 9 9 8 10

   * - Date
     - Binary
     - Environment
     - ok
     - not ok
     - SKIP
     - Valid?
   * - 2026-12-02
     - ``rustrun``
     - amd64 container, emulated kernel, arm64 ``tests/init``
     - 468
     - 57
     - 76
     - No
   * - 2026-12-02
     - upstream 1.30.1
     - amd64 container, emulated kernel
     - 450
     - 75
     - 72
     - No
   * - 2026-12-02
     - ``rustrun``
     - arm64 native
     - 529
     - 11
     - 73
     - Not the pinned oracle, Fedora defaults
   * - 2026-12-02
     - ``rustrun``
     - x86-64 QEMU guest, partial, aborted at a hung checkpoint
     - 361 ok, 94 not ok at last check
     - \-
     - \-
     - Partial, correct ``tests/init``
   * - 2026-12-02
     - ``rustrun``
     - x86-64 QEMU guest, complete, after the fixes above (cgroupfs manager)
     - 540
     - **0**
     - 38
     - **Yes**
   * - 2026-12-02
     - upstream 1.30.1
     - x86-64 QEMU guest, complete, same harness
     - 493
     - 47
     - 39
     - Yes (reference; tests are newer than 1.30.1)
   * - 2026-12-02
     - ``rustrun``, ``CGROUP_MANAGER=systemd``: ``test_cgroup_setup``,
       ``test_start``, ``test_cgroup_resources``, ``test_update``
     - x86-64 QEMU guest
     - 101
     - **0**
     - 17
     - Yes
   * - 2026-12-02
     - ``rustrun``, under a PTY (``script``): ``test_terminal``, ``test_tty``,
       ``test_exec``, ``test_detach``
     - x86-64 QEMU guest
     - 38
     - 4
     - 0
     - Yes; the 4 failures are test bugs, see below
   * - 2026-12-02
     - ``rustrun``, rootless leg (user ``fedora``, ``Delegate=yes``)
     - x86-64 QEMU guest
     - 540
     - **0**
     - 230
     - Yes
   * - 2026-12-02
     - ``rustrun``, systemd leg including ``test_resources.py`` and force-cgroup-v1
     - x86-64 QEMU guest
     - 115
     - **0**
     - 19
     - Yes
   * - 2026-12-02
     - ``rustrun``, selinux leg (``unconfined_t``): ``process-selinux-label``
     - x86-64 QEMU guest
     - 1
     - **0**
     - 0
     - Yes (a real pass, not a skip)
   * - 2026-12-02
     - ``rustrun``, cgroup v1 (hybrid) root leg
     - x86-64 QEMU guest
     - 537
     - 3
     - 68
     - Yes; the 3 failures also fail on the oracle (``cgroup-cpu-realtime``: kernel
       without ``RT_GROUP_SCHED``; ``mount-ro-cgroup``: test expects v2;
       ``checkpoint-restore-with-runc-config``: CP.9 flake)
   * - 2026-12-02
     - ``rustrun``, root leg re-run on cgroup v2 after the v1 work
     - x86-64 QEMU guest
     - 540
     - **0**
     - 38
     - Yes

TAP ``#SKIP`` lines are counted in the ``ok`` total. The arm64 row is not a
reference comparison (Fedora default crun, not 1.30.1, and not x86).


Skip audit (the 38 skips of the complete rustrun run)
=====================================================

Every skip is environmental or a defect of the test itself. The upstream oracle
skips the same tests in the same environment (the oracle skips one more:
``process-selinux-label``, which rustrun runs and passes).

.. list-table::
   :header-rows: 1
   :widths: 40 35 25

   * - Skips
     - Reason
     - Can they run here?
   * - ``memory-disable-oom``, ``v1-subsystems``, ``v1-exec-cgroup-subpath``,
       ``resources-cpu-quota-minus-one``
     - need cgroup v1
     - Yes on the hybrid guest (v1 leg): all four pass
   * - ``cgroup-owner-delegation``, ``run-rootless-netns-with-userns``
     - need rootless mode
     - Yes (rootless leg): pass
   * - ``cgroup-cpu-realtime``
     - realtime needs cgroup v1 **and** a kernel with ``CONFIG_RT_GROUP_SCHED``;
       Fedora's kernel has none (fails on the oracle in the v1 leg too)
     - No, not without a custom kernel
   * - ``sd-notify-proxy``, ``annotation-systemd-subgroup``,
       ``annotation-delegate-cgroup[-dotdot]``, ``annotation-systemd-force-cgroup-v1``
     - need ``CGROUP_MANAGER=systemd`` (the last also a v1 ``name=systemd`` mount)
     - Yes (systemd leg): all pass
   * - 18 TTY tests (``terminal-*``, ``console-socket``, ``test-*-tty``,
       ``exec-test-uid-tty``)
     - need a TTY on stdout
     - Yes under ``script``: all pass except 4, which fail on the oracle too
   * - ``process-apparmor-profile*`` (3)
     - AppArmor not available (Fedora's kernel is built without it)
     - Yes in the Ubuntu 24.04 guest (item 30): all three pass
   * - ``sysctl-kernel-hostname``, ``sysctl-multiple``
     - The test skips on any error mentioning "sysctl"; crun and rustrun both reject
       ``kernel.hostname`` with the same message: the sysctl ``kernel.hostname``
       conflicts with OCI field ``hostname``
     - No: the test cannot reach its assertion on any runtime
   * - ``annotation-pidfd-receiver``
     - The test calls ``tests/init check-feature pidfd``, which ``init.c`` does not
       implement ("unknown feature")
     - No: a defect of the suite, skipped on every runtime
   * - ``setgroups-deny``, ``additional-gids-setgroups-deny``
     - only meaningful for non-root
     - Yes (rootless leg): pass
   * - ``mount-propagation-shared``
     - skipped by the test: known upstream issue 2392
     - No

The four failures under a PTY (``terminal-allocation``, ``terminal-detach``,
``terminal-exec``, ``terminal-exec-no-tty``) are defects of the tests, and they
fail identically on the oracle. ``test_terminal_allocation`` runs ``/init isatty``
without the fd argument that ``init`` requires. The other three use ``--detach``
with a terminal and no ``--console-socket``, which crun rejects by design.


Open items
==========

* Fixed: the ``test_checkpoint_restore.py`` flake (CP.9). The tests start the
  container with ``run --detach`` without waiting for it, poll ``state`` until
  ``running``, then read ``/proc/<pid>/cmdline``. ``start`` unlinked ``exec.fifo``
  (which makes ``state`` say ``running``) before the init had even woken up, and
  inside ``execve`` the kernel tears down the forked runtime's address space, which
  is far larger than C crun's and takes milliseconds under TCG. The cmdline read
  then saw the runtime's argv or an empty one. ``start`` now writes the fifo, waits
  until the init drops its ``O_CLOEXEC`` end (``POLLERR`` on the write end) and the
  new cmdline is in place, and only then unlinks. Measured with item 31: 3/1500
  before, 1500/1500 after (oracle 0/1500). The earlier ``runc-dump.log not found``
  reports were the same race seen through another test.
* Fixed: ``rustrun --version | head -1`` panicked on ``EPIPE``, and ``> /dev/full``
  panicked on ``ENOSPC``. The Rust runtime ignores ``SIGPIPE``; rustrun now restores
  ``SIG_DFL`` at startup (also for every child it spawns) and its CLI output ignores
  write errors like C ``printf``. Both now match the oracle (exit 141, exit 0).
* Not reproduced (CP.13): leaked ``/init memhog 10`` processes after failed CRIU
  tests. With ``ENOSPC`` injected into the pre-dump test at several tmpfs sizes,
  neither rustrun nor the oracle left a process or a container behind, and 3 full
  CRIU file runs left none. The earlier leaks were from manually killed runs and a
  full ``/tmp`` (item 25).
* The TTY, systemd, selinux, rootless and v1 legs are all part of ``guest-run.sh``.
* Tests that cannot pass on any runtime as written (test defects, reported rather
  than edited): ``sysctl-kernel-hostname`` and ``sysctl-multiple`` (skip on the
  always-rejected ``kernel.hostname``), ``annotation-pidfd-receiver`` (``init`` has no
  ``check-feature pidfd``), and ``terminal-allocation``, ``terminal-detach``,
  ``terminal-exec``, ``terminal-exec-no-tty`` (fail under a PTY on the oracle as
  well).
* ``process-apparmor-profile*`` run in the Ubuntu guest (item 30), not in the Fedora
  guest. ``cgroup-cpu-realtime`` needs a kernel with ``CONFIG_RT_GROUP_SCHED``;
  neither Fedora's nor Ubuntu's stock kernel has it.
