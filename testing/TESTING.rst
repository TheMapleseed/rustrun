=======
Testing
=======

This document lists every test suite in the repository, what each one covers,
and how to run it. It is the reference for contributors and for anyone deciding
how far to trust rustrun. For what the project is and how close it is to crun,
read `README.rst <../README.rst>`_ first. The Linux distributions it has been
exercised on are listed in `Distributions tested`_.

Paths in this document are relative to the repository root. The Automake test
rig and every suite live in ``testing/`` (the suites are in ``testing/tests/``).

.. contents:: On this page
   :local:
   :depth: 2


Quick reference
===============

.. list-table::
   :header-rows: 1
   :widths: 40 35 25

   * - I want to
     - Run
     - Needs
   * - Check formatting, lints and the Rust unit and integration tests
     - ``cargo fmt --all -- --check``, ``cargo clippy --workspace --all-targets -- -D warnings``, ``cargo test --workspace``
     - Rust toolchain
   * - Run a quick OCI conformance check
     - ``./testing/tests/run-rust-tests-docker.sh --smoke``
     - Docker or OrbStack (works from macOS)
   * - Run the whole OCI conformance suite on Linux
     - ``./testing/tests/run-rust-tests.sh --all``
     - Linux, root or user namespaces
   * - Run one conformance file
     - ``./testing/tests/run-rust-tests.sh test_commands.py``
     - Linux, root or user namespaces
   * - Run the same checks CI runs
     - ``./testing/tests/ci.sh <job>`` (job names are in `Continuous integration`_)
     - Depends on the job

Continuous integration runs most of these on every change. The workflow
definitions are in ``.github/workflows/``: ``rust.yml`` for the Rust checks and
``test.yaml`` for the C build and the ecosystem jobs. The body of each C job is
in ``testing/tests/ci.sh``, so every job can be reproduced locally.


Rust tests
==========

The product is ``crates/rustrun``. The workspace has 236 unit tests across the
crates listed below, plus one integration test file for the binary,
``crates/rustrun/tests/stdout_errors.rs``. That file checks that a closed pipe
or a full device does not make the program panic.

.. list-table::
   :header-rows: 1
   :widths: 25 15 60

   * - Crate
     - Unit tests
     - Purpose (from the crate's own description)
   * - ``utils``
     - 46
     - Shared utilities for the conversion
   * - ``linux``
     - 47
     - Linux isolation primitives: namespaces, mounts, signals, pivot, exec
   * - ``cgroup``
     - 41
     - Cgroup management
   * - ``seccomp``
     - 19
     - Seccomp filter apply (OCI ``linux.seccomp``)
   * - ``registry``
     - 16
     - OCI Distribution Spec client
   * - ``image-build``
     - 9
     - Containerfile and Dockerfile builds
   * - ``status``
     - 9
     - On-disk status and container listing
   * - ``criu``
     - 6
     - CRIU checkpoint and restore
   * - ``oci-spec``
     - 6
     - Serde types for the OCI runtime spec (``config.json``)
   * - ``net``
     - 6
     - Engine networking (bridge, host, none, pasta)
   * - ``libcrun``
     - 6
     - Safe Rust library API for the product binary
   * - ``libcrun-sys``
     - 5
     - Safe OS facade (``rustix`` and thin Linux wrappers)
   * - ``handlers``
     - 5
     - Custom container handlers
   * - ``image-store``
     - 7
     - OCI Image Layout content store
   * - ``engine``
     - 4
     - Daemonless engine orchestration (pull, unpack, run, compose)
   * - ``rustrun``
     - 4
     - The command-line binary
   * - ``libcrun-capi``
     - 0
     - C ABI for the bindings (checked by the ``build-capi`` gate below)

The ``rust.yml`` workflow runs these checks on every change:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Job
     - What it checks
   * - ``cargo fmt``
     - ``cargo fmt --all -- --check``
   * - ``cargo clippy``
     - ``cargo clippy --workspace --all-targets -- -D warnings``, with warnings
       treated as errors
   * - ``cargo test``
     - ``cargo test --workspace``
   * - ``cargo forbid-unsafe``
     - Fails if ``unsafe`` appears under ``crates/`` outside ``crates/libcrun-sys``
       (system calls) and ``crates/libcrun-capi`` (the C ABI)
   * - ``cargo build-capi``
     - Builds ``libcrun-capi`` and runs ``testing/tests/abi/check-libcrun-capi-symbols.sh``
       on the static library, so the C interface cannot drift silently
   * - ``build crun``
     - Builds the product binary with each feature set in its matrix


OCI conformance suite (Python)
==============================

The main test suite is the OCI conformance suite in ``testing/tests/test_*.py``. It is
the suite crun uses, and it is kept unmodified: rustrun is run against it, not
the other way round. Each file is a standalone program that checks one area of
the runtime. The files are grouped below by the area they cover.

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Area
     - Files
   * - Container lifecycle
     - ``test_create.py``, ``test_start.py``, ``test_delete.py``,
       ``test_detach.py``, ``test_commands.py``, ``test_error_handling.py``,
       ``test_null_config_values.py``, ``test_custom_handler.py``,
       ``test_hooks.py``
   * - Processes and exec
     - ``test_exec.py``, ``test_pid.py``, ``test_pid_file.py``,
       ``test_cwd.py``, ``test_preserve_fds.py``
   * - Terminals and I/O
     - ``test_terminal.py``, ``test_tty.py``
   * - Filesystem, mounts and devices
     - ``test_mounts.py``, ``test_paths.py``, ``test_devices.py``,
       ``test_bpf_devices.py``
   * - Users, privileges and security
     - ``test_uid_gid.py``, ``test_capabilities.py``, ``test_seccomp.py``,
       ``test_sysctl.py``, ``test_hostname.py``, ``test_domainname.py``
   * - Namespaces, networking and OCI features
     - ``test_namespaces.py``, ``test_net_device.py``, ``test_linux_features.py``,
       ``test_oci_features.py``, ``test_annotations.py``, ``test_time.py``
   * - Resources, cgroups and scheduling
     - ``test_cgroup_setup.py``, ``test_cgroup_resources.py``,
       ``test_resources.py``, ``test_update.py``, ``test_limits.py``,
       ``test_rlimits.py``, ``test_scheduler.py``, ``test_io_priority.py``,
       ``test_mempolicy.py``
   * - Checkpoint and restore
     - ``test_checkpoint_restore.py``

All 42 files are listed in ``PYTHON_TESTS`` in ``testing/Makefile.am``, so ``make check``
runs every one of them.

Running it
----------

.. code-block:: console

   $ ./testing/tests/run-rust-tests.sh test_commands.py    # one file
   $ ./testing/tests/run-rust-tests.sh --all                # every file
   $ ./testing/tests/run-rust-tests-docker.sh --smoke       # quick check, in a container
   $ ./testing/tests/run-rust-tests-docker.sh --all         # full run, in a container

``run-rust-tests.sh`` builds rustrun, sets ``OCI_RUNTIME`` to the binary and runs
the files. ``--smoke`` in the Docker wrapper runs three core files
(``test_commands.py``, ``test_start.py`` and ``test_create.py``), which is the
quick check to run before a commit.

You can also point any file at a binary yourself:

.. code-block:: console

   $ OCI_RUNTIME=$PWD/target/debug/rustrun python3 testing/tests/test_commands.py

Some files need a specific environment, such as a systemd host or CRIU. The CI
jobs below show how each group is run.

Running against the reference crun
----------------------------------

To compare against the pinned upstream binary (crun 1.30.1) instead of rustrun,
set ``CRUN_ORACLE=1``. The Docker wrapper then runs the same files against the
binary at ``.oracle/crun-1.30.1-linux-amd64`` (override with
``CRUN_ORACLE_BIN``), and checks its version against ``CRUN_ORACLE_VERSION``:

.. code-block:: console

   $ CRUN_ORACLE=1 ./testing/tests/run-rust-tests-docker.sh --smoke

The reference binary is not committed. How to download and check it is in
`TEST-ENVIRONMENT.rst <TEST-ENVIRONMENT.rst>`_, step 1 of the
reproduction section.

Running it in a container
-------------------------

On macOS, or on any host without the right kernel features, the Docker wrapper
runs the suite in a privileged Linux container:

.. code-block:: console

   $ ./testing/tests/run-rust-tests-docker.sh --smoke

The container image defaults to ``fedora:41`` (override with
``CRUN_DOCKER_IMAGE``). The cargo features default to ``seccomp,systemd,criu``
(override with ``CRUN_RS_FEATURES``).


The C tree: testing rig and comparison rig
==========================================

rustrun contains no C in the product. The repository still carries the
historic crun C code, and the Automake build around it, because they are the
**testing rig** and the **comparison rig** for the Rust implementation. They
are kept on purpose and are not shipped.

How the pieces fit together:

.. list-table::
   :header-rows: 1
   :widths: 22 38 40

   * - Layer
     - What it is
     - Where
   * - Product
     - The Rust workspace. ``crates/rustrun`` builds ``rustrun`` and the
       ``crun`` alias. ``crates/libcrun-capi`` builds ``libcrun.a`` and
       ``libcrun.so``, which implement the public C header.
     - ``crates/``
   * - Build wrapper
     - A thin Automake layer. Its ``rust-rustrun``, ``rust-crun`` and
       ``rust-libcrun`` targets call ``cargo``, ``make install`` installs the
       result, and the same layer builds ``testing/tests/init`` and the Python and Lua
       bindings.
     - ``testing/configure.ac``, ``testing/Makefile.am``
   * - Frozen C tree
     - The historic C library, the ``libocispec`` submodule that generates
       the OCI parsers, the 13 C unit tests and the fuzzer. Nothing in the
       product links it.
     - ``testing/tests/libcrun/``, ``testing/libocispec/``, ``testing/tests/tests_libcrun_*.c``

The links between them:

.. code-block:: text

   testing/tests/libcrun/libcrun.h     the public C API (the compatibility bar)
        ^                          ^
        | implemented by           | compiled into, for tests only
   crates/libcrun-capi        libcrun_testing.la  (built by `make check`)
        |                          ^
        | linked by                | linked by
   Python and Lua bindings    C unit tests, fuzzer, no_openat2

Three jobs follow from this layout.

Testing rig: C unit tests
-------------------------

``testing/tests/tests_libcrun_*.c`` (13 programs) test the **historic C library**, not
the rustrun binary. They link ``libcrun_testing.la``, a library that
``make check`` builds from ``testing/tests/libcrun/`` and that is never installed.
``make check`` builds and runs them, and the ``check`` CI job runs
``make check``. Each test returns ``0`` on pass, ``-1`` on fail and ``77`` on
skip.

``testing/tests/no_openat2.c`` is also built for the ``check-no-openat2`` CI job, which
runs the suite with ``openat2(2)`` blocked to exercise the fallback path.

Compatibility bar: the C ABI
----------------------------

``testing/tests/libcrun/libcrun.h`` is the public C API. ``crates/libcrun-capi``
implements it, and ``testing/tests/abi/check-libcrun-capi-symbols.sh`` fails if the
exported symbols drift from that header. The Python and Lua bindings link the
Rust ``libcrun``. See `ABI and bindings`_.

Comparison rig: the reference crun
----------------------------------

rustrun is judged against real crun. Two mechanisms do this:

* The **guest legs** run the conformance suite against rustrun and against the
  pinned crun 1.30.1 binary in the same virtual machine. This is the
  comparison that produces the numbers in `Known results`_. See
  `Guest legs (the parity runs)`_.
* The **parity compare** runner (``testing/tests/run-rust-parity-compare-docker.sh``)
  creates one OCI bundle with two runtimes and diffs namespaces, mounts,
  capabilities, cgroup layout, root filesystem and identity. See
  `Ecosystem integration`_ for its current limit.


Engine tests
============

The default build includes an engine with Podman-style ``pull``, ``build``,
``run``, ``ps``, ``logs``, ``stop``, ``rm``, ``volume`` and ``compose``. These
scripts exercise it. They are in addition to the conformance suite and do not
replace it.

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Script
     - What it checks
   * - ``testing/tests/engine/01-pull-run.sh``
     - ``pull``, then ``run --rm``
   * - ``testing/tests/engine/02-lifecycle.sh``
     - Detached run, then ``ps``, ``logs``, ``stop``, rename and ``rm``
   * - ``testing/tests/engine/03-compose-yaml.sh``
     - Converts a YAML compose file to KDL, then ``compose up`` and ``down``
   * - ``testing/tests/engine/bench-cold-run.sh``
     - Measures the wall-clock time of a cold run of a cached image (a
       benchmark, not a pass/fail gate)

``testing/tests/run-rust-engine-smoke-docker.sh`` runs the smoke set (pull, build and
run) in a privileged Linux container. ``testing/tests/engine/run-corpus-docker.sh`` runs
the corpus in the same way.

Untrusted rootfs tests
----------------------

``testing/tests/rust/adversarial/`` covers a hostile **container rootfs**: symlink races,
mount flips, ``..`` traversal and dangling links. The OCI config and the bundle
are trusted in this model. The unit-level cases run with ``cargo test``. The
Linux cases run with the conformance suite, in ``test_paths.py`` and
``test_mounts.py``. The threat model is in `THREAT_MODEL.md <THREAT_MODEL.md>`_.


Ecosystem integration
=====================

These check that rustrun works under the tools that call it. The ``ci.sh`` jobs
run in CI. The ``*-docker.sh`` wrappers run the same suites in a privileged
container on a developer machine.

.. list-table::
   :header-rows: 1
   :widths: 25 45 30

   * - Suite
     - What it runs
     - Entry point
   * - Podman
     - Podman's end-to-end tests with rustrun as the runtime. ``--smoke`` runs a
       few core cases; ``--run-suite`` runs the ``run`` group.
     - ``testing/tests/run-rust-podman-docker.sh``; CI job ``podman``
   * - containerd
     - containerd's integration tests with rustrun as the runtime. ``--smoke``
       runs a few core tests.
     - ``testing/tests/run-rust-containerd-docker.sh``; CI job ``containerd``
   * - OCI runtime-tools
     - The validation suite from ``opencontainers/runtime-tools``. The Docker
       runner's inner script was repaired and has not been re-run since.
     - ``testing/tests/run-rust-oci-validation-docker.sh``; CI job ``oci-validation``
   * - Parity compare
     - One bundle created by two runtimes, with namespaces, mounts, capabilities,
       cgroup layout, root filesystem and identity diffed. **Limit:** the script
       takes ``./crun`` from the Automake build as its reference, and that build
       now produces the Rust binary, so both sides are rustrun until the
       reference is a real C crun. It passes ``bash -n`` but has not been run end
       to end since it was repaired. The meaningful comparison today is the
       guest legs.
     - ``testing/tests/run-rust-parity-compare-docker.sh``
   * - runc integration
     - runc's integration suite run against crun, with a rootful and a rootless
       variant.
     - CI job ``runc-integration``
   * - Rootless systemd
     - The conformance suite with the systemd cgroup manager, run rootless inside
       a systemd user session.
     - ``testing/tests/run_rootless_systemd.sh``


Continuous integration
======================

The ``test.yaml`` workflow runs one job per entry below. Each one calls
``testing/tests/ci.sh <job>`` (the ``build`` jobs call the ``cross-*`` cases).

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Job
     - What it checks
   * - ``check``
     - ``make check`` (the frozen suites and the conformance suite)
   * - ``check-sanitizers``
     - ``make check`` built with the address and undefined-behaviour sanitizers
   * - ``check-no-openat2``
     - The suite with ``openat2(2)`` blocked
   * - ``check-systemd``
     - The suite with the systemd cgroup manager
   * - ``disable-systemd``
     - A build without systemd support
   * - ``enable-shared``
     - A shared-library build
   * - ``embedded-blake3``, ``system-blake3``
     - Builds using the embedded and the system BLAKE3 library
   * - ``podman``, ``containerd``, ``oci-validation``
     - The ecosystem suites in `Ecosystem integration`_
   * - ``runc-integration``
     - The runc integration suite, rootful and rootless
   * - ``checkpoint-restore``
     - The checkpoint and restore checks
   * - ``bindings``
     - Builds the Python and Lua bindings and runs
       ``python/test_python_bindings.py`` and ``lua/test_lua_bindings.lua``
   * - ``alpine-build``, ``centos9-build``, ``centos10-build``
     - Build checks on those distributions
   * - ``wasmedge-build``, ``krun-build``
     - Build checks for the WasmEdge and krun variants
   * - ``clang-format``, ``clang-check``, ``cppcheck``
     - Formatting and static analysis of the C code
   * - ``fuzzing``
     - The honggfuzz run (see `Fuzzing`_)
   * - ``build`` (static and shared), ``cross``
     - Builds on ``armv7`` and ``riscv64``
   * - ``shellcheck``
     - ``shellcheck`` on the shell scripts
   * - ``lint``
     - ``codespell`` and ``ruff``
   * - ``keyring``
     - Validates ``testing/crun.keyring`` with ``testing/build-aux/keyring_validate.sh``
   * - ``zizmor``, ``codeql``
     - Workflow security analysis and CodeQL code scanning

The ``rust.yml`` workflow runs the Rust jobs listed in `Rust tests`_.


Fuzzing
=======

``testing/tests/fuzzing/run-tests.sh`` runs honggfuzz on ``tests_libcrun_fuzzer``, the
fuzz driver for the historic C library. The run time is split across the test
cases. The default is 600 seconds; the ``fuzzing`` CI job uses 300. Crashing
inputs are saved to a crash directory. The fuzzer targets the C library, so it
does not fuzz rustrun directly.


ABI and bindings
================

* **Symbol gate.** ``testing/tests/abi/check-libcrun-capi-symbols.sh`` checks the
  exported symbols of ``libcrun-capi`` against the expected list. It runs in CI
  as ``build-capi``.
* **Smoke program.** ``testing/tests/abi/smoke.c`` calls the library from C.
* **Bindings.** The Python and Lua bindings each have a test script (see the
  ``bindings`` job).


Guest legs (the parity runs)
============================

The guest legs run the binary-level suite inside virtual x86-64 machines. They
run rustrun and the pinned crun 1.30.1 binary in the same environment, so the
numbers in the parity table in `README.rst <README.rst>`_ can be compared. The
legs are not part of CI: they need a host that can run QEMU under emulation.

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Leg
     - What it runs
   * - ``root``
     - The full suite as root, with the cgroupfs cgroup manager.
   * - ``pty``
     - The files that need a terminal, each under ``script`` so it has a real PTY.
   * - ``systemd``
     - The cgroup, start, resources and update files with the systemd cgroup manager.
   * - ``selinux``
     - ``process-selinux-label``, from a caller in the unconfined SELinux domain.
   * - ``rootless``
     - The full suite as the unprivileged ``fedora`` user, with a delegated cgroup.
   * - ``v1``
     - The root leg on a guest booted with the hybrid cgroup hierarchy. Run on request.
   * - ``apparmor``
     - The three AppArmor tests, in an Ubuntu 24.04 guest (the Fedora kernel has no
       AppArmor).

The scripts are in ``testing/tests/vm/``:

* ``testing/tests/vm/start-vm.sh`` and ``testing/tests/vm/start-vm-ubuntu.sh`` boot the guests.
* ``testing/tests/vm/guest-run.sh`` runs the root, pty, systemd, selinux, rootless and v1
  legs, for rustrun and the reference binary.
* ``testing/tests/vm/rootless-leg.sh`` and ``testing/tests/vm/apparmor-leg.sh`` are the per-leg
  helpers.
* ``testing/tests/vm/crun-test-bpf.te`` is the SELinux policy module the Fedora guest needs.

The step-by-step procedure, the reasons behind each environment fix, and the
recorded results are in `TEST-ENVIRONMENT.rst <TEST-ENVIRONMENT.rst>`_.

Distributions tested
====================

rustrun is intended to run on any Linux distribution. It talks to the kernel
directly and the Cargo build links no distribution libraries (see
Dependencies in `README.rst <README.rst>`_). That is a design property, not a
test result. The tables below record what has actually been run. A
distribution that is not listed is untested, not unsupported.

Run by us, with recorded results
--------------------------------

.. list-table::
   :header-rows: 1
   :widths: 22 30 28 20

   * - Distribution
     - Environment
     - What ran
     - Recorded in
   * - Fedora 41, x86-64
     - QEMU virtual machine under emulation (``testing/tests/vm/start-vm.sh``)
     - The ``root``, ``pty``, ``systemd``, ``selinux`` and ``rootless`` legs, with
       crun 1.30.1 in the same guest
     - `Known results`_; `TEST-ENVIRONMENT.rst <TEST-ENVIRONMENT.rst>`_
   * - Ubuntu 24.04, x86-64
     - QEMU virtual machine under emulation (``testing/tests/vm/start-vm-ubuntu.sh``)
     - The ``apparmor`` leg (the three AppArmor tests)
     - `TEST-ENVIRONMENT.rst <TEST-ENVIRONMENT.rst>`_, item 30
   * - Fedora 41 userland, aarch64
     - Docker container on OrbStack (``testing/tests/run-rust-tests-docker.sh``)
     - Conformance / engine harnesses; OCI localvalidation + podman ``--smoke``
       re-verified green 2026-12-09 (see ``RUST_CONVERSION_TODO.md`` M3.10)
     - ``RUST_CONVERSION_TODO.md``

Configured in CI, results not recorded here
-------------------------------------------

The workflow definitions say where each job runs. Their results are on the CI
service, not in this repository.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Environment
     - Jobs
   * - Ubuntu (GitHub-hosted ``ubuntu-latest``; ``ubuntu-24.04`` for
       ``runc-integration``)
     - The Rust jobs in ``rust.yml``, and the ``test.yaml`` jobs that have no
       container image of their own (``check`` and its variants,
       ``runc-integration``, ``shellcheck``, ``lint`` and the security scans)
   * - Ubuntu on emulated ``armv7`` and ``riscv64``
     - The ``build`` and ``cross`` jobs
   * - Fedora container images (``quay.io/fedora/fedora``, ``latest`` and ``45``)
     - ``podman``, ``oci-validation``, ``fuzzing``, ``krun-build``,
       ``wasmedge-build``, ``clang-format``, ``clang-check`` and ``cppcheck``
   * - Ubuntu container image (``ubuntu:noble``)
     - ``containerd``

Known gaps
----------

* The ``alpine-build``, ``centos9-build``, ``centos10-build``,
  ``system-blake3`` and ``krun-build`` images install a C toolchain but no Rust
  toolchain, and ``make`` stops with "cargo not found" without one. As
  written, those jobs cannot build rustrun, so there is no evidence yet for
  musl (Alpine) or for CentOS Stream. The images need a Rust toolchain.
* Every virtual machine run is x86-64. The only arm64 evidence is the container
  runs on OrbStack, which use the OrbStack kernel.
* No distribution other than Fedora 41 and Ubuntu 24.04 has run the guest legs.


Known results
=============

Results change as the code and the test files change, so the numbers live in
one place: the parity table in `README.rst <README.rst>`_ and the detailed
run log in ``RUST_CONVERSION_TODO.md``.

Guest-legs parity with crun 1.30.1
----------------------------------

The guest legs are five groups run inside a virtual machine, against crun
1.30.1 in the same environment: the default (root) group, rootless, SELinux,
systemd cgroups and the terminal (PTY) group. The harness scripts are committed in ``testing/tests/vm/``. The VM images, the SSH keys
and the reference binary stay in the gitignored ``.oracle/`` directory. The
procedure is in
`TEST-ENVIRONMENT.rst <TEST-ENVIRONMENT.rst>`_.

* No test that crun 1.30.1 passes fails on rustrun, in any group.
* Four terminal tests fail on rustrun, and crun fails the same four in the same
  environment: ``terminal-allocation``, ``terminal-detach``, ``terminal-exec``
  and ``terminal-exec-no-tty``. This is a limit of the test environment, not a
  rustrun regression.

Full conformance suite
----------------------

The guest binary-target close-out (``RUST_CONVERSION_TODO.md`` CP.6,
2026-12-02) is **540 passed / 0 failed / 38 skipped** on x86-64 QEMU Fedora 41.
An earlier nested OrbStack dip (453/1/86, ``cgroup-exec-frozen-subcgroup``) was
superseded by that guest run. Engine harnesses re-verified 2026-12-09: OCI
localvalidation **PASSED** (including ``mounts.t``); podman ``--smoke``
**5/5**. The full frozen suite is not repeated on every change; guest legs and
smoke/OCI are the day-to-day bar.

Comparison with crun 1.31
-------------------------

Every number above is against crun 1.30.1. The current stable release is 1.31,
which adds security hardening that rustrun has not yet been checked against.
The open item is in ``RUST_CONVERSION_TODO.md``.


Coverage
========

Coverage needs a build configured with ``--enable-coverage``, plus ``lcov``
(and ``genhtml`` for the HTML report):

.. code-block:: console

   $ ./configure --enable-coverage
   $ make coverage-summary

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Target
     - What it does
   * - ``make coverage-check``
     - Resets the counters and runs ``make check`` single-threaded to collect data.
   * - ``make coverage-summary``
     - Prints an lcov summary, leaving out system headers under ``/usr``.
   * - ``make coverage-html``
     - Writes the HTML report to ``docs/coverage/``.
   * - ``make coverage-xml``
     - Writes ``coverage.xml``.
   * - ``make coverage-multi-env``
     - Runs ``testing/tests/run_coverage_multi_env.py``, which runs the suite in several
       environments. Requires root.
   * - ``make coverage-clean``
     - Removes the coverage data and reports.

Helper and reference files
==========================

These files support the tests but are not tests themselves.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - File
     - Purpose
   * - ``testing/tests/tests_utils.py``
     - Helper module imported by the Python suite.
   * - ``testing/tests/tap.h``
     - TAP output helper for the C unit tests.
   * - ``testing/tests/runc-integration-skip.txt``
     - The runc integration tests that ``testing/tests/ci.sh runc-integration`` skips. One
       entry per line, as ``<file>.bats: <test name>``, with the reason in the
       file's header.
   * - ``testing/tests/probe-c-clone.sh``
     - A diagnostic probe that compares the C and Rust create path for the cgroup
       join. It is not run by CI. It copies the source from ``/src`` to ``/work``
       and installs Fedora packages, so it runs only in a container.
   * - ``testing/tests/fuzzing/Dockerfile``
     - The image used by the fuzzing job.
   * - ``testing/tests/engine/README.md``
     - Notes on the engine scripts.
   * - ``testing/tests/rust/adversarial/README.md``
     - Notes on the untrusted-rootfs tests.

Adding tests
============

* Put new Rust tests next to the code they test, in the relevant crate.
* Do not modify the frozen suites (``testing/tests/test_*.py``, ``testing/tests/tests_libcrun_*.c``).
  To add a Python test, register it in ``PYTHON_TESTS`` in ``testing/Makefile.am``.
* If a test needs an environment the default runners do not provide, document
  the requirement in the test and in the CI job that runs it.
* Run ``cargo fmt`` and ``cargo clippy -- -D warnings`` before you push. CI fails
  on either.
