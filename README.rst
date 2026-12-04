.. image:: docs/crun.svg
   :width: 450
   :height: 450
   :align: center
   :alt: rustrun logo

=======
rustrun
=======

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

The build also produces a binary named ``crun``, so Podman, CRI-O or
containerd can use rustrun as a drop-in replacement without being told
anything has changed.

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
  `RUST_CONVERSION_TODO.md <RUST_CONVERSION_TODO.md>`_.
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
  after every change. The full crun test suite was last recorded at 453 pass,
  1 fail and 86 skipped (2 December 2026), and that run is not repeated on
  every change.
* **Only x86-64 Linux has been tested.**
* **Speed and memory have not been benchmarked** for rustrun. See
  `Performance`_.

So: good enough to build, read, test and try; not something we would yet tell
you to put on a production node in place of crun without running your own
workload against it first.


What you may have to contend with
=================================

If you are thinking about using, reviewing or contributing to this project,
start with `RUST_CONVERSION_TODO.md <RUST_CONVERSION_TODO.md>`_. It is the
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
* `RUST_CONVERSION.md <RUST_CONVERSION.md>`_: how the C code maps onto the Rust
  crates, and the rules of the conversion.
* `RUST_CODING.md <RUST_CODING.md>`_: the readability and safety rules the code
  is held to.
* `TESTING.rst <TESTING.rst>`_: every test suite in the repository, and how to
  run each one.
* `THREAT_MODEL.md <THREAT_MODEL.md>`_ and `SECURITY.md <SECURITY.md>`_.
* `docs/TEST-ENVIRONMENT.rst <docs/TEST-ENVIRONMENT.rst>`_: how the test virtual
  machine and the crun comparison binary are set up, and every quirk we hit.
* `docs/FULL_STACK_FUTURE.md <docs/FULL_STACK_FUTURE.md>`_: where the engine is
  going.
* `AGENTS.md <AGENTS.md>`_: layout and contribution rules.
* `crun.1.md <crun.1.md>`_: the user documentation (the command-line manual).


Building and testing
====================

The product is the pure Rust binary in ``crates/rustrun``. First-party crates
are ``#![forbid(unsafe_code)]``; the only ``unsafe`` lives at two edges,
``crates/libcrun-sys`` (system calls) and ``crates/libcrun-capi`` (the C ABI
for the Python and Lua bindings). There is no foreign-function call into the
old crun C code.

With Cargo (the primary way)
----------------------------

.. code-block:: console

   $ cargo build --release -p rustrun --features seccomp,systemd,criu
   $ ./target/release/rustrun --version
   $ ./target/release/crun --version   # the OCI drop-in alias

Running crun's test suites against it
-------------------------------------

The suites are crun's own and are not modified; you only point them at the
binary:

.. code-block:: console

   $ ./tests/run-rust-tests-docker.sh --smoke   # Linux / Docker harness
   $ OCI_RUNTIME=$PWD/target/debug/rustrun python3 tests/test_commands.py

The frozen C unit-test sources live under ``tests/libcrun/``. They are test
fixtures, not part of the product.

Every test suite in the repository, what it covers, how CI runs it and how to
run it locally, is listed in `TESTING.rst <TESTING.rst>`_.

With the Automake wrapper
-------------------------

``make install`` builds and installs the Rust binary (it needs ``cargo`` on
your ``PATH``). Override the features with ``CRUN_CARGO_FEATURES`` (the default
is ``seccomp,systemd,criu``):

.. code-block:: console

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
`RUST_CONVERSION_TODO.md <RUST_CONVERSION_TODO.md>`_, deliberately not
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

   # podman --runtime /usr/bin/crun run --rm --memory 512k fedora echo it works
   it works


Releases
========

rustrun has no tagged releases yet (its version is 0.0.0).

Upstream crun's releases are on its
`releases page <https://github.com/containers/crun/releases>`_, and the
current stable one is **1.31**. Each release artifact is signed by one of the
keys in the `crun.keyring <crun.keyring>`_ file at the root of this
repository. To verify, for example, the 1.31 amd64 binary:

.. code-block:: console

   $ gpg --no-default-keyring --keyring ./crun.gpg --import crun.keyring
   $ gpg --no-default-keyring --keyring ./crun.gpg --verify crun-1.31-linux-amd64.asc crun-1.31-linux-amd64


Dependencies
============

Product (Rust) build
--------------------

.. code-block:: console

   $ # Fedora
   $ sudo dnf install -y cargo rust gcc libseccomp-devel systemd-devel libcap-devel

Cargo features of interest: ``seccomp``, ``systemd``, ``criu``, ``wasm``,
``wasmer``, ``wasmedge``, ``wamr``, ``spin``, ``mono`` and ``krun``. The
``engine`` feature is on by default.

Legacy Automake and C tree (optional)
-------------------------------------

These are only needed to rebuild the legacy C sources, or to generate the
libocispec parsers used by the C unit tests.

Fedora
~~~~~~

.. code-block:: console

   $ sudo dnf install -y \
       autoconf automake gcc git-core glibc-static \
       libcap-devel libseccomp-devel libtool make pkg-config \
       python python-libmount systemd-devel json-c-devel

RHEL / CentOS Stream 9
~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   $ sudo dnf config-manager --set-enabled crb
   $ sudo dnf install -y \
       autoconf automake gcc git-core glibc-static \
       libcap-devel libseccomp-devel libtool make pkg-config \
       python python-libmount systemd-devel json-c-devel

RHEL / CentOS Stream 10
~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   $ sudo dnf config-manager --set-enabled crb
   $ sudo dnf install -y \
       autoconf automake gcc git-core glibc-static \
       libcap-devel libseccomp-devel libtool make pkg-config \
       python python-libmount systemd-devel

Ubuntu
~~~~~~

.. code-block:: console

   $ sudo apt-get install -y make git gcc build-essential pkgconf libtool \
      libsystemd-dev libprotobuf-c-dev libcap-dev libseccomp-dev libjson-c-dev \
      autoconf python3 automake

Alpine
~~~~~~

.. code-block:: console

   # apk add gcc automake autoconf libtool gettext pkgconf git make musl-dev \
       python3 libcap-dev libseccomp-dev json-c-dev argp-standalone

Tumbleweed
~~~~~~~~~~

.. code-block:: console

   # zypper install make automake autoconf gettext libtool gcc libcap-devel \
   systemd-devel libjson-c-devel libseccomp-devel python3 \
   glibc-static;

Tumbleweed needs libseccomp's header location passed as a compiler flag:

.. code-block:: console

   # ./autogen.sh
   # ./configure CFLAGS='-I/usr/include/libseccomp'
   # make

Shared libraries
----------------

The Automake build can still produce a shared C ``libcrun`` with
``./configure --enable-shared`` for legacy consumers. The installed ``crun``
binary itself is the Rust crate.


Static build
============

You can build a statically linked binary from this repository with the Nix
derivation in `nix/ <nix/>`_ (the flake builds ``rustrun`` with Cargo). The
builds are reproducible and produce a stripped x86-64 ELF binary linked
against `glibc <https://www.gnu.org/software/libc>`_.

Nix
---

To build it by installing the Nix package manager locally:

.. code-block:: console

   $ curl -L https://nixos.org/nix/install | sh
   $ git clone --recursive https://github.com/TheMapleseed/rustrun.git && cd rustrun
   $ nix --extra-experimental-features "nix-command flakes" build "path:.#crun-static-amd64"
   $ ./result/bin/crun --version

Ansible
-------

An `Ansible role <https://github.com/alvistack/ansible-role-crun>`_ is
available that automates installing a statically linked **upstream crun**
binary on the operating systems it supports. It installs upstream crun, not
rustrun:

.. code-block:: console

   $ sudo su -
   # mkdir -p ~/.ansible/roles
   # cd ~/.ansible/roles
   # git clone https://github.com/alvistack/ansible-role-crun.git crun
   # cd ~/.ansible/roles/crun
   # pip3 install --upgrade --ignore-installed --requirement requirements.txt
   # molecule converge
   # molecule verify


Lua bindings
============

A Lua binding is available. See `the README <lua/README.md>`_ for more
information.
