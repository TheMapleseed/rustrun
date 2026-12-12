=======
rustrun
=======

.. raw:: html

   <p align="center">
     <picture>
       <source media="(prefers-color-scheme: dark)" srcset="docs/rustrun-dark.svg">
       <img src="docs/rustrun-light.svg" alt="rustrun logo" width="260">
     </picture>
   </p>

   <p align="center">
     <a href="https://github.com/TheMapleseed/rustrun/actions/workflows/test.yaml"><img src="https://github.com/TheMapleseed/rustrun/actions/workflows/test.yaml/badge.svg" alt="test workflow status"></a>
     <a href="https://github.com/TheMapleseed/rustrun/actions/workflows/rust.yml"><img src="https://github.com/TheMapleseed/rustrun/actions/workflows/rust.yml/badge.svg" alt="rust workflow status"></a>
     <a href="https://github.com/TheMapleseed/rustrun/actions/workflows/release.yaml"><img src="https://github.com/TheMapleseed/rustrun/actions/workflows/release.yaml/badge.svg" alt="artifact and release workflow status"></a>
     <a href="https://github.com/TheMapleseed/rustrun/actions/workflows/codeql-analysis.yml"><img src="https://github.com/TheMapleseed/rustrun/actions/workflows/codeql-analysis.yml/badge.svg" alt="CodeQL analysis status"></a>
     <a href="https://github.com/TheMapleseed/rustrun/releases"><img src="https://img.shields.io/github/v/release/TheMapleseed/rustrun?label=release" alt="latest release"></a>
     <a href="https://github.com/TheMapleseed/rustrun/pkgs/container/rustrun"><img src="https://img.shields.io/badge/ghcr.io-themapleseed%2Frustrun-2188ff?logo=docker&logoColor=white" alt="container image on GHCR"></a>
   </p>

The small program that actually starts containers, rewritten in Rust.

.. contents:: On this page
   :local:
   :depth: 1


In plain terms
==============

Most server software today runs in *containers*: an application packed up
together with everything it needs, and walled off from the rest of the
machine so that it behaves the same everywhere and cannot trample its
neighbours.

Tools like Docker and Podman make containers pleasant to use, but they do not
build those walls themselves. When it is time to actually start a container,
they hand the job to a small program that talks directly to the Linux kernel.
That program is called a **container runtime**. If Docker or Podman is the
front of the restaurant taking your order, the runtime is the kitchen.

**rustrun is a container runtime.** Its goal is to be a drop-in replacement for
an existing runtime called `crun <https://github.com/containers/crun>`_, which
is written in C: the same command line and behaviour, so that Podman, CRI-O
and containerd can switch to it without being changed. The runtime itself is
written entirely in the Rust programming language. Rust was chosen because the
compiler catches a whole family of memory bugs before the program ever runs,
and a container runtime is exactly the kind of program (often running with
administrator rights, always handling input it should not trust) where those
bugs hurt the most.

"Drop-in" is the goal, not a finished claim. How close it is today is in
`Where we stand`_. The C code has not disappeared from the repository: the
old test sources, the Automake install wrapper and the C interface used by the
Python and Lua bindings are still there. The runtime's own code, including its
seccomp, systemd and CRIU support, is Rust. Like any Linux program it still
uses the system C library (glibc) underneath.

Who is this for?
----------------

* **If you just use Docker or Podman day to day,** you do not need to do
  anything. This is plumbing underneath those tools, and you would only ever
  switch to it on purpose.
* **If you run or build container infrastructure,** rustrun is meant as a
  drop-in replacement for crun that you can try and compare. Read
  `Where we stand`_ before you do.
* **If you read or write systems code,** this is a large, careful port with a
  candid to-do list. Start at `What you may have to contend with`_.


Reading the documentation
=========================

This repository has several documents, each written for a different reader. The
documentation guide says which document answers which question, and the order to
read them in: `docs/index.rst <docs/index.rst>`_.

To get the source, keep it up to date and run it, read
`docs/getting-started.rst <docs/getting-started.rst>`_.

What is this, more precisely?
=============================

Technically, rustrun is an *OCI runtime*. It implements the
`OCI runtime specification <https://github.com/opencontainers/runtime-spec>`_,
the standard that Podman, CRI-O and containerd all use to ask a runtime to
start a container. Given a container's configuration, it sets up the isolation
the Linux kernel provides and then starts your process inside it. That means
*namespaces* (which give the container its own view of processes, network and
files), *cgroups* (which cap how much CPU and memory it can use), mounts, a
*seccomp* filter (which limits the system calls it may make) and Linux
*capabilities* (which limit what "root" inside the container is allowed to
do). ``runc`` and ``crun`` are the runtimes you are most likely to have met.

rustrun is written in Rust (edition 2024) and is a port of crun, not a fresh
design: the C code was reimplemented piece by piece and checked, over and over,
against crun's own test suite.

The build produces one binary, ``rustrun``. Podman, CRI-O or containerd can
use it as their OCI runtime by pointing their runtime setting at it; it
accepts the same OCI command line as crun.

On top of the runtime, the default build includes an optional "engine": a
Docker- or Podman-style command line (``pull``, ``build``, ``run``, ``ps``,
``logs``, ``stop``, ``rm``, ``volume`` and ``compose``) inside the same single
file, with no background service (daemon) to install. If you only want the
runtime, build with ``--no-default-features``. The engine is the newer and
less proven half of the project; see `What you may have to contend with`_
below.


Where we stand
==============

The short version: on the tests we run, rustrun behaves like crun. It is not
yet a released product, and it has not been compared against the newest crun.

Which crun?
-----------

* **Baseline: crun 1.30.1.** This tree started from that release, and it is
  the version every parity number below was measured against.
* **Current stable crun: 1.31**, published on 12 November 2026
  (`release notes <https://github.com/containers/crun/releases/tag/1.31>`_).
  rustrun has **not** been compared against 1.31 yet. That release is mostly
  security hardening (fixes for two published security vulnerabilities, known
  as CVEs, plus a long list of smaller fixes to how mounts, commands and
  symlinks are handled), so the comparison matters. It is tracked as an open item in
  `testing/RUST_CONVERSION_TODO.md <testing/RUST_CONVERSION_TODO.md>`_.
* **rustrun's own version is 0.0.0.** There are no tagged rustrun releases
  yet.

Measured parity with crun 1.30.1
--------------------------------

We take crun's own test files, unmodified, and run them against both rustrun
and the real crun 1.30.1 inside a Fedora x86-64 virtual machine. The tests are
split into five groups, each covering a different way of running a container.
"Pass / fail" is the number of individual tests that passed and failed. Last
measured on 4 December 2026:

.. list-table::
   :header-rows: 1
   :widths: 40 30 30

   * - Test group
     - rustrun (pass / fail)
     - crun 1.30.1 (pass / fail)
   * - Default (running as administrator, "root")
     - 540 / 0
     - 493 / 47
   * - Rootless (running without administrator rights)
     - 540 / 0
     - 522 / 18
   * - SELinux (an extra Linux security mode)
     - 1 / 0
     - 1 / 0
   * - systemd (resource limits managed by systemd)
     - 115 / 0
     - 111 / 4
   * - Terminal (interactive shells and terminals)
     - 38 / 4
     - 34 / 8

How to read that table honestly:

* **No test that crun passes fails on rustrun**, in any group.
* **The four rustrun failures are shared with crun.** They are all about giving
  a container an interactive terminal (``terminal-allocation``,
  ``terminal-detach``, ``terminal-exec`` and ``terminal-exec-no-tty``), and
  they also fail on real crun in this virtual machine. They come from how
  terminals work in the test environment, not from a rustrun difference, so
  they are not being chased as rustrun bugs.
* **Do not read "540 vs 493" as "rustrun is better than crun".** The test
  files are newer than the 1.30.1 binary, so crun 1.30.1 fails tests for
  features it did not have yet. rustrun is held to the tests, not to the
  older binary. Against 1.31 the gap should narrow.
* **This is a slice, not the whole suite.** The five groups are what we re-run
  after every change. The full frozen suite on the x86-64 guest reference was
  last recorded at **540 pass / 0 fail / 38 skip** (2 December 2026; see
  ``testing/RUST_CONVERSION_TODO.md`` CP.6). An earlier nested OrbStack run
  (453/1/86) was superseded by that guest close-out.
* **Full local battery (11–12 December 2026).** Against the current tree, the
  Docker / OrbStack harnesses were also green: frozen ``--all`` **540 / 0**,
  OCI localvalidation **PASSED**, engine smoke **OK**, Podman smoke and
  ``--run-suite run`` (**125 / 0**), containerd smoke and full integration
  (**0 fails**), ``cargo`` crate tests, C UNIT_TESTS (**12 / 0**), and C/Rust
  parity compare. Details and how to re-run each suite are in
  `testing/TESTING.rst <testing/TESTING.rst>`_ and `Building and testing`_
  below. GitHub Actions runs the same families of checks on every push and
  pull request (see `GitHub Actions`_).
* **x86-64 is the parity reference.** Local harnesses also run on aarch64
  (for example under OrbStack on Apple Silicon).
* **Speed and memory have not been benchmarked** for rustrun. See
  `Performance`_.

So: good enough to build, read, test and try; not something we would yet tell
you to put on a production node in place of crun without running your own
workload against it first.


What you may have to contend with
=================================

If you are thinking about using, reviewing or contributing to this project,
start with `testing/RUST_CONVERSION_TODO.md <testing/RUST_CONVERSION_TODO.md>`_. It is the
working ledger of the project, and it is deliberately candid. In it you will
find:

* the **open fix batches** from a full code review of the Rust code (lifecycle,
  cgroup, exec and user namespaces, the C-ABI and syscall layer, the CLI and
  utilities, the engine), with the findings that are still open;
* the **"do not delete" notes** that record decisions and measurements, such as
  why ``create_linux`` and ``exec_linux`` are kept as single fork sequences to
  match crun, and where the parity numbers above come from;
* the **known gaps by crate**, for example in the image builder and the
  network setup;
* the **full-stack engine plan** (images, networking, volumes, compose) and
  how far along each piece is;
* the **open comparison with crun 1.31**.

Other documents worth knowing about:

* `docs/index.rst <docs/index.rst>`_: the documentation guide, with a glossary of
  the terms used across the documents.
* `docs/getting-started.rst <docs/getting-started.rst>`_: cloning, updating,
  building and running rustrun.
* `testing/RUST_CONVERSION.md <testing/RUST_CONVERSION.md>`_: how the C code maps onto the Rust
  crates, and the rules of the conversion.
* `RUST_CODING.md <RUST_CODING.md>`_: the readability and safety rules the code
  is held to.
* `testing/TESTING.rst <testing/TESTING.rst>`_: every test suite in the repository, and how to
  run each one.
* `THREAT_MODEL.md <THREAT_MODEL.md>`_ and `SECURITY.md <SECURITY.md>`_.
* `testing/TEST-ENVIRONMENT.rst <testing/TEST-ENVIRONMENT.rst>`_: how the test virtual
  machine and the crun comparison binary are set up, and every quirk we hit.
* `docs/FULL_STACK_FUTURE.md <docs/FULL_STACK_FUTURE.md>`_: where the engine is
  going.
* `AGENTS.md <AGENTS.md>`_: layout and contribution rules.
* `testing/rustrun.1.md <testing/rustrun.1.md>`_: the user documentation (the command-line manual).


Getting rustrun
===============

Each release tag is published from CI with a signed build-provenance record.

In your own container build
---------------------------

Every release publishes a multi-architecture image, ``ghcr.io/themapleseed/rustrun``
(amd64, arm64, ppc64le, riscv64, s390x). It contains only the static
``rustrun`` binary at ``/usr/local/bin/rustrun``, so you can copy it into your
own image without installing anything. Replace ``<tag>`` with a release tag
from the `releases page <https://github.com/TheMapleseed/rustrun/releases>`_:

.. code-block:: dockerfile

   FROM your-base-image
   COPY --from=ghcr.io/themapleseed/rustrun:<tag> /usr/local/bin/rustrun /usr/local/bin/rustrun

Docker and Podman pick the matching architecture automatically. To check that
the image was built by this project's CI:

.. code-block:: console

   $ gh attestation verify oci://ghcr.io/themapleseed/rustrun:<tag> --repo TheMapleseed/rustrun

From the release page
---------------------

Each release attaches one static binary per architecture
(``rustrun-<tag>-linux-<arch>``, plus a ``-disable-systemd`` variant), source
tarballs and a ``CHECKSUMS`` file. Check a download against the checksums and
its provenance before you run it:

.. code-block:: console

   $ sha256sum --check --ignore-missing CHECKSUMS
   $ gh attestation verify rustrun-<tag>-linux-amd64 --repo TheMapleseed/rustrun

Building and testing
====================

The product is the pure Rust binary in ``crates/rustrun``. First-party crates
are ``#![forbid(unsafe_code)]``; the only ``unsafe`` lives at two edges,
``crates/libcrun-sys`` (system calls) and ``crates/libcrun-capi`` (the C ABI
for the Python and Lua bindings). There is no foreign-function call into the
old crun C code.

Clone, build, and smoke-test
----------------------------

You need a Rust toolchain (`rustup <https://rustup.rs/>`_; edition **2024**),
a C linker (``gcc`` or ``clang``), and **Linux** to run containers. On macOS,
build locally if you like, but run the Docker harnesses below (OrbStack or
Docker Desktop) for anything that starts a container. Step-by-step notes are
also in `docs/getting-started.rst <docs/getting-started.rst>`_.

.. code-block:: console

   $ git clone https://github.com/TheMapleseed/rustrun.git
   $ cd rustrun
   $ cargo build --release -p rustrun --features seccomp,systemd,criu
   $ ./target/release/rustrun --version

   $ cargo fmt --all -- --check
   $ cargo clippy --workspace --all-targets -- -D warnings
   $ cargo test --workspace

   # Quick frozen-suite smoke (works from macOS via Docker / OrbStack)
   $ ./testing/tests/run-rust-tests-docker.sh --smoke

The default build includes the optional **engine** (``pull`` / ``run`` /
``compose``, and so on). For an OCI-runtime-only binary:

.. code-block:: console

   $ cargo build --release -p rustrun --no-default-features --features seccomp,systemd,criu

Running the full local battery
------------------------------

The suites are crun's own (and the ecosystem harnesses) and are not rewritten
for rustrun; you point them at the Rust binary. Prefer the Docker wrappers
from a host that may not be Linux:

.. code-block:: console

   $ ./testing/tests/run-rust-tests-docker.sh --all          # frozen OCI Python suite
   $ ./testing/tests/run-rust-oci-validation-docker.sh      # OCI runtime-tools localvalidation
   $ ./testing/tests/run-rust-engine-smoke-docker.sh        # engine pull / run / compose
   $ ./testing/tests/run-rust-podman-docker.sh --smoke       # Podman e2e smoke
   $ ./testing/tests/run-rust-podman-docker.sh --run-suite run
   $ ./testing/tests/run-rust-containerd-docker.sh --smoke   # containerd integration smoke
   $ ./testing/tests/run-rust-containerd-docker.sh           # full containerd integration
   $ ./testing/tests/run-rust-parity-compare-docker.sh       # C vs Rust parity spots

On Linux as root (or with user namespaces), you can also drive the frozen
suite without Docker:

.. code-block:: console

   $ ./testing/tests/run-rust-tests.sh --all
   $ OCI_RUNTIME=$PWD/target/debug/rustrun python3 testing/tests/test_commands.py

The frozen C unit-test sources live under ``testing/tests/libcrun/``. They are
test fixtures, not part of the product binary. Every suite, what it covers,
how CI runs it, and how to reproduce each job locally is in
`testing/TESTING.rst <testing/TESTING.rst>`_.

GitHub Actions
--------------

Every push to ``main``, every tag, and every pull request runs the workflows
under ``.github/workflows/``. Status badges are at the top of this page;
live runs are at
`github.com/TheMapleseed/rustrun/actions <https://github.com/TheMapleseed/rustrun/actions>`_.

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Workflow
     - What it does
   * - `rust.yml <https://github.com/TheMapleseed/rustrun/actions/workflows/rust.yml>`_
     - ``cargo fmt``, ``clippy -D warnings``, ``cargo test --workspace``,
       forbid ``unsafe`` outside ``libcrun-sys`` / ``libcrun-capi``, build
       ``libcrun-capi`` and check exported symbols, and matrix builds of the
       ``rustrun`` binary across feature sets.
   * - `test.yaml <https://github.com/TheMapleseed/rustrun/actions/workflows/test.yaml>`_
     - Cross builds, Automake ``check`` variants, Podman, containerd, OCI
       validation, bindings, checkpoint/restore, fuzzing, Wasm/krun builds,
       runc-integration, and related jobs via ``testing/tests/ci.sh``.
   * - `release.yaml <https://github.com/TheMapleseed/rustrun/actions/workflows/release.yaml>`_
     - Static musl binaries per architecture, source dist, GHCR image publish,
       and signed build-provenance attestations on tags.
   * - `codeql-analysis.yml <https://github.com/TheMapleseed/rustrun/actions/workflows/codeql-analysis.yml>`_
     - CodeQL security analysis.
   * - `actionlint.yml <https://github.com/TheMapleseed/rustrun/actions/workflows/actionlint.yml>`_
     - Lints the workflow YAML itself.

To reproduce a ``test.yaml`` job locally (same entry point CI uses):

.. code-block:: console

   $ ./testing/tests/ci.sh check          # example job name
   $ ./testing/tests/ci.sh podman
   $ ./testing/tests/ci.sh containerd
   $ ./testing/tests/ci.sh oci-validation

Job names and what each installs are listed under **Continuous integration**
in `testing/TESTING.rst <testing/TESTING.rst>`_.

With the Automake wrapper
-------------------------

``make install`` builds and installs the Rust binary (it needs ``cargo`` on
your ``PATH``). Override the features with ``CRUN_CARGO_FEATURES`` (the default
is ``seccomp,systemd,criu``):

.. code-block:: console

   $ cd testing
   $ ./autogen.sh
   $ ./configure
   $ make
   $ sudo make install

The Python and Lua bindings link the Rust ``libcrun`` C ABI
(``crates/libcrun-capi``, built with ``make rust-libcrun``).


Why another implementation?
===========================

Most of the tools in the Linux container world are written in Go. A systems
language is a better fit for a low-level tool like a container runtime.
``runc``, the most widely used runtime, is written in Go; it re-execs itself
and uses a small module written in C to set up the environment before the
container process starts. crun avoided that by being written in C throughout.

rustrun takes the same idea one step further. It keeps crun's behavior (that
is what the tests pin down) but moves the code to a language where the
compiler rules out whole classes of memory-safety bugs, which is a good trade
for a program that often runs as root and parses untrusted container
configuration. Like crun, it is also meant to be usable as a library, without
an external process, through the C ABI in ``crates/libcrun-capi``.


Performance
===========

The figures below are **upstream crun's** (the C implementation), measured by
its author, and are kept here as the bar rustrun is aiming at. **They are not
rustrun measurements.** rustrun has not been benchmarked against them yet; a
measured pass over the create, start and exec path is an open item in
`testing/RUST_CONVERSION_TODO.md <testing/RUST_CONVERSION_TODO.md>`_, deliberately not
guessed at before there is a measurement.

Elapsed time on the crun author's machine for running 100 containers
sequentially, each running ``/bin/true``:

.. list-table::
   :header-rows: 1

   * -
     - crun
     - runc
     - difference
   * - 100 x ``/bin/true``
     - 0:01.69
     - 0:03.34
     - -49.4%

crun also needs less memory, so it can run containers under much tighter
limits than runc can:

.. code-block:: console

   # podman --runtime /usr/bin/runc run --rm --memory 4M fedora echo it works
   Error: container_linux.go:346: starting container process caused "process_linux.go:327: getting pipe fds for pid 13859 caused \"readlink /proc/13859/fd/0: no such file or directory\"": OCI runtime command not found error

   # podman --runtime /usr/bin/rustrun run --rm --memory 512k fedora echo it works
   it works


Releases
========

rustrun has no tagged releases yet (its version is 0.0.0).

Upstream crun's releases are on its
`releases page <https://github.com/containers/crun/releases>`_, and the
current stable one is **1.31**. Each release artifact is signed by one of the
keys in the `testing/crun.keyring <testing/crun.keyring>`_ file in ``testing/``
repository. To verify, for example, the 1.31 amd64 binary:

.. code-block:: console

   $ gpg --no-default-keyring --keyring ./crun.gpg --import testing/crun.keyring
   $ gpg --no-default-keyring --keyring ./crun.gpg --verify crun-1.31-linux-amd64.asc crun-1.31-linux-amd64


Dependencies
============

rustrun depends on the Linux kernel, not on a particular distribution. The
requirements below use generic names; install the equivalent packages with
your distribution's package manager (development headers are usually called
``*-dev`` or ``*-devel``). The distributions the project has actually been
run on are listed in `testing/TESTING.rst <testing/TESTING.rst>`_.

Product (Rust) build
--------------------

* A Rust toolchain. `rustup <https://rustup.rs/>`_ provides one on any Linux
  distribution; the repository pins edition 2024.
* A C compiler and linker (``gcc`` or ``clang``), which ``rustc`` uses to link.

The Cargo build needs no other distribution libraries: none of the crates
links a system library or calls ``pkg-config``, and the CI ``crun`` build job
installs nothing but the Rust toolchain. The one exception is the C-ABI
library ``libcrun-capi``, whose CI job installs the libseccomp headers and
``binutils`` (for the ``nm`` symbol check).

Cargo features of interest: ``seccomp``, ``systemd``, ``criu``, ``wasm``,
``wasmer``, ``wasmedge``, ``wamr``, ``spin``, ``mono`` and ``krun``. The
``engine`` feature is on by default.

Legacy Automake and C tree (optional)
-------------------------------------

These are only needed to rebuild the frozen C test tree, to generate the
libocispec parsers used by the C unit tests, or to build the Python and Lua
bindings. Neither the runtime nor the Rust tests need them. See
`testing/TESTING.rst <testing/TESTING.rst>`_ for what this tree is used for.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Requirement
     - Used for
   * - ``autoconf``, ``automake``, ``libtool``, ``make``, ``pkg-config``
     - Generating and running the build system (``testing/autogen.sh``).
   * - A C compiler (``gcc`` or ``clang``)
     - The C unit tests, the fuzzer and ``testing/tests/init``.
   * - ``git``
     - Fetching the ``libocispec`` submodule.
   * - Python 3
     - The conformance suite and the libocispec generator.
   * - Development headers for ``libcap``, ``libseccomp``, ``json-c`` and
       ``systemd``
     - Compiling the C library the unit tests exercise.
   * - Static C library (``glibc-static`` or the equivalent)
     - Linking ``testing/tests/init`` as a static binary.
   * - ``argp-standalone``
     - Only on libcs that lack ``argp``, such as musl.

If ``configure`` cannot find ``seccomp.h``, pass its directory in ``CFLAGS``:

.. code-block:: console

   $ cd testing
   $ ./autogen.sh
   $ ./configure CFLAGS='-I/usr/include/libseccomp'
   $ make


Shared libraries
----------------

The Automake build can still produce a shared C ``libcrun`` with
``./configure --enable-shared`` for legacy consumers. The installed ``rustrun``
binary itself is the Rust crate.


Static build
============

The release binaries are fully static and linked against
`musl <https://musl.libc.org>`_ by ``rust-lld``; no C compiler is needed. They
are built for ``amd64``, ``arm64``, ``ppc64le`` and ``riscv64`` (``s390x`` has
no musl standard library in stable Rust yet). With a Rust toolchain installed:

.. code-block:: console

   $ git clone --recursive https://github.com/TheMapleseed/rustrun.git && cd rustrun
   $ testing/build-aux/build-static.sh amd64 ./rustrun systemd
   $ ./rustrun --version

The second argument of ``build-static.sh`` is the output file; the optional
third argument is ``systemd`` (default) or ``no-systemd``.


Lua bindings
============

A Lua binding is available. See `the README <lua/README.md>`_ for more
information.

License
=======

The rustrun binary (the ``rustrun`` crate) is free software under the GNU General
Public License, version 3 or, at your option, any later version. The full text is
in `COPYING <COPYING>`_.

The library crates it is built from (``libcrun``, ``libcrun-capi``, ``libcrun-sys``,
``rustrun-engine`` and the other workspace crates) are licensed
``LGPL-2.1-or-later``, as the libcrun code they derive from is. Their license is
the ``license`` field in each crate's ``Cargo.toml``.

The C test oracle under ``testing/`` keeps the licenses of the crun sources it
contains: GPL-2.0-or-later (text in `testing/COPYING.gplv2 <testing/COPYING.gplv2>`_)
and LGPL-2.1-or-later (text in `testing/COPYING.libcrun <testing/COPYING.libcrun>`_).
