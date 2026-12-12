===============
Getting started
===============

This page covers getting the source, keeping it up to date, building rustrun, and
running it. It is the practical companion to `README.rst <../README.rst>`_. For
which other document to read next, see `docs/index.rst <index.rst>`_.

.. contents:: On this page
   :local:
   :depth: 2


1. Get the source
=================

Clone the repository from GitHub:

.. code-block:: console

   $ git clone https://github.com/TheMapleseed/rustrun.git
   $ cd rustrun

The default branch is ``main``.


2. Keep it up to date
=====================

Fetch the newest commits on your checkout:

.. code-block:: console

   $ git pull --ff-only

``--ff-only`` stops if your local branch has commits the remote does not, so a
merge never happens without you choosing it.

The Cargo build below does not need submodules. Only the Automake (C) build uses
the ``libocispec`` submodule:

.. code-block:: console

   $ git submodule update --init --recursive   # only for the Automake build


3. What you need
================

* **Linux** to run containers. The runtime uses Linux namespaces and cgroups, so
  it does not run natively on macOS. The test suite runs on macOS through Docker
  or OrbStack (see `TESTING.rst <../testing/TESTING.rst>`_).
* **Root**, or a user namespace for the rootless variants, to run containers.
* **A Rust toolchain.** ``rust-toolchain.toml`` selects the stable channel with
  ``rustfmt`` and ``clippy``. If you have rustup installed, it picks these up
  automatically.
* **CRIU**, only for checkpoint and restore. The test suite checks for version
  4.3 or later.


4. Build
========

Build the runtime with the features most users need:

.. code-block:: console

   $ cargo build --release -p rustrun --features seccomp,systemd,criu
   $ ./target/release/rustrun --version

The build produces one binary, ``rustrun``. Tools that expect the name ``crun``
can use rustrun through a symlink, which the testing rig creates; see
`TESTING.rst <../testing/TESTING.rst>`_.

The default build also includes an optional **engine**, which pulls images,
builds them, and runs containers in a Podman-like style. To get only the OCI
runtime, add ``--no-default-features``.

Run the Rust unit and integration tests before you rely on a build:

.. code-block:: console

   $ cargo test --workspace


5. Run a container
==================

The OCI runtime runs a container from a **bundle**: a directory holding a root
filesystem and a ``config.json`` file. The ``spec`` command writes a default
``config.json``:

.. code-block:: console

   $ mkdir -p bundle/rootfs && cd bundle
   $ ../target/release/rustrun spec

The engine path is easier to start with. It pulls an image, then runs it. The
image store is ``$RUSTRUN_STORE`` if you set it, otherwise ``/var/lib/rustrun``, or
``$XDG_DATA_HOME/rustrun`` (see `AGENTS.md <../AGENTS.md>`_).

.. code-block:: console

   $ export RUSTRUN_STORE="$HOME/.local/share/rustrun"
   $ ./target/release/rustrun pull alpine:latest
   $ ./target/release/rustrun run --rm alpine:latest echo hello

A Docker-to-rustrun mapping for the engine commands is in
`docs/FULL_STACK_FUTURE.md <FULL_STACK_FUTURE.md>`_.


6. Check that it works
======================

The quick check for the conformance suite runs in a Linux container, so it also
works from macOS:

.. code-block:: console

   $ ./testing/tests/run-rust-tests-docker.sh --smoke

The full local battery (frozen suite, OCI validation, engine smoke, Podman,
containerd, parity) and how GitHub Actions maps onto those harnesses are in
`README.rst <../README.rst>`_ under **Building and testing**. Every suite, and
how to reproduce each CI job with ``testing/tests/ci.sh``, is in
`TESTING.rst <../testing/TESTING.rst>`_. Live workflow status is at
`github.com/TheMapleseed/rustrun/actions <https://github.com/TheMapleseed/rustrun/actions>`_.


7. After you update
===================

Each time you pull new commits, rebuild and run the checks again:

.. code-block:: console

   $ git pull --ff-only
   $ cargo build --release -p rustrun --features seccomp,systemd,criu
   $ cargo test --workspace
