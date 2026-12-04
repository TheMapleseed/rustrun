====================
Documentation guide
====================

This page is the map of the documentation in this repository. It says which
document answers which question, the order that makes sense to read them in, and
what the terms mean. Start with the table below if you already know what you
need.

.. contents:: On this page
   :local:
   :depth: 2


Find the right document
=======================

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - I want to
     - Read
   * - Understand what rustrun is and how close it is to crun
     - `README.rst <../README.rst>`_
   * - Get the source, update it, build it and run something
     - `docs/getting-started.rst <getting-started.rst>`_
   * - Find every test suite and know how to run each one
     - `TESTING.rst <../testing/TESTING.rst>`_
   * - Repeat the parity measurements, or understand a skipped or failed test
     - `testing/TEST-ENVIRONMENT.rst <../testing/TEST-ENVIRONMENT.rst>`_
   * - See what is finished, what is open, and what must not be removed
     - `RUST_CONVERSION_TODO.md <../testing/RUST_CONVERSION_TODO.md>`_
   * - Contribute code
     - `CONTRIBUTING.md <../CONTRIBUTING.md>`_, then `AGENTS.md <../AGENTS.md>`_
   * - Report a security problem
     - `SECURITY.md <../SECURITY.md>`_


Reading order for a newcomer
============================

1. `README.rst <../README.rst>`_: what the project is, in plain terms, and where
   it stands against crun.
2. `docs/getting-started.rst <getting-started.rst>`_: get the source and run it.
3. `TESTING.rst <../testing/TESTING.rst>`_: what is tested, and how.
4. `RUST_CONVERSION_TODO.md <../testing/RUST_CONVERSION_TODO.md>`_: what is still open. It
   is long. Read the section headings first.
5. `testing/TEST-ENVIRONMENT.rst <../testing/TEST-ENVIRONMENT.rst>`_, only if you need to repeat
   the parity runs or want the detail behind a result.


All the documents
=================

Files ending in ``.rst`` are reStructuredText. Files ending in ``.md`` are
Markdown. GitHub renders both, and the links between them work both on GitHub and
in a local clone.

Start here
----------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Document
     - What it answers
   * - `README.rst <../README.rst>`_
     - What rustrun is, who it is for, the parity table with crun, and which crun
       release is current.
   * - `docs/getting-started.rst <getting-started.rst>`_
     - How to clone, update, build and run rustrun.
   * - `TESTING.rst <../testing/TESTING.rst>`_
     - Every test suite in the repository, what it covers, and how to run it.
   * - `testing/TEST-ENVIRONMENT.rst <../testing/TEST-ENVIRONMENT.rst>`_
     - How the parity runs were set up in the virtual machines, the reproduction
       steps, and every environment problem that was fixed on the way.

For contributors
----------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Document
     - What it answers
   * - `CONTRIBUTING.md <../CONTRIBUTING.md>`_
     - How to propose a change.
   * - `AGENTS.md <../AGENTS.md>`_
     - The repository layout and the rules for commits, tests and pull requests.
       Written for automated agents, but the same rules apply to people.
   * - `RUST_CODING.md <../RUST_CODING.md>`_
     - The readability and safety rules for the Rust code.
   * - `RUST_CONVERSION.md <../testing/RUST_CONVERSION.md>`_
     - The plan for converting crun from C to Rust, and the rules that come with it.
   * - `RUST_CONVERSION_TODO.md <../testing/RUST_CONVERSION_TODO.md>`_
     - The status of each piece, the open items, and the items that must not be
       deleted. Each entry says whether it is done, open, or deliberately deferred.
   * - `design-docs/error_handling.md <../design-docs/error_handling.md>`_
     - The error-handling convention of the historic C code.

Design and reference
--------------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Document
     - What it answers
   * - `docs/FULL_STACK_FUTURE.md <FULL_STACK_FUTURE.md>`_
     - The plan for the engine (images, networking, volumes, compose), and how each
       Docker command maps to rustrun.
   * - `docs/status-layout.md <status-layout.md>`_
     - The on-disk layout of container state, which the Rust code must read and write
       the same way as crun.
   * - `docs/annotations-inventory.md <annotations-inventory.md>`_
     - The ``run.oci`` annotations crun reads, and the semantics to preserve.
   * - `docs/abi-checklist.md <abi-checklist.md>`_
     - An inventory of every public symbol of the C interface.
   * - `THREAT_MODEL.md <../THREAT_MODEL.md>`_
     - What counts as a security vulnerability, and what is trusted.
   * - `docs/cargo-license-audit.md <cargo-license-audit.md>`_
     - The licence review of the Rust dependencies.

Users and examples
------------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Document
     - What it answers
   * - `rustrun.1.md <../testing/rustrun.1.md>`_
     - The command-line manual. The generated man page is kept in git.
   * - `krun.1.md <../testing/krun.1.md>`_
     - The manual for the ``krun`` variant.
   * - `docs/wasm-wasi-example.md <wasm-wasi-example.md>`_
     - A worked example of a WebAssembly workload run through a custom handler,
       inherited from crun.
   * - `docs/wasm-wasi-on-kubernetes.md <wasm-wasi-on-kubernetes.md>`_
     - Running a WebAssembly workload on Kubernetes, inherited from crun.
   * - `docs/mono-example.md <mono-example.md>`_
     - A worked example of a Mono (.NET) workload through a custom handler,
       inherited from crun.

Where a folder has its own notes
--------------------------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Document
     - What it answers
   * - `testing/tests/engine/README.md <../testing/tests/engine/README.md>`_
     - The engine test scripts.
   * - `testing/tests/rust/adversarial/README.md <../testing/tests/rust/adversarial/README.md>`_
     - The tests for a hostile container root filesystem.
   * - `testing/tests/vm/ <../testing/tests/vm/>`_
     - The scripts that boot the virtual machines for the parity runs. They are
       described in `testing/TEST-ENVIRONMENT.rst <../testing/TEST-ENVIRONMENT.rst>`_.


Words used in these documents
=============================

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Term
     - Meaning
   * - OCI runtime
     - The program that starts a container from a bundle. The Open Container
       Initiative defines the format of a bundle and how a runtime should behave.
   * - Bundle
     - A directory with a root filesystem and a ``config.json`` describing the
       container.
   * - crun
     - The C-based OCI runtime that rustrun is meant to replace. Current stable
       release: 1.31. The parity measurements use 1.30.1.
   * - rustrun
     - This project: a Rust OCI runtime that is meant to be a drop-in replacement
       for crun.
   * - Drop-in replacement
     - A program that other tools can use in place of crun without changes to the
       tools.
   * - Engine
     - The optional part of rustrun that pulls and builds images and runs
       containers in a Podman-like style. It is on by default.
   * - Namespace
     - A Linux feature that gives a process its own view of things such as
       processes, mounts or the network.
   * - cgroup
     - A Linux feature that limits and accounts for the resources a group of
       processes uses, such as CPU, memory and the number of processes.
   * - seccomp
     - A Linux feature that filters which system calls a process may make.
   * - CRIU
     - A tool that checkpoints a running process to files and restores it later.
   * - Conformance suite
     - The Python tests in ``testing/tests/test_*.py``. They are crun's own tests, run
       against whichever runtime binary is given.
   * - Frozen tests
     - The test files that are not edited, so that the results can be compared
       with crun's. ``testing/tests/test_*.py`` and ``testing/tests/tests_libcrun_*.c`` are frozen.
   * - Oracle
     - The reference binary a run is compared against: the pinned upstream crun
       1.30.1.
   * - Parity
     - In the measured environments, rustrun passes every test that the reference binary passes.
   * - Leg
     - One group of tests run in one environment, such as the root leg or the
       rootless leg. See `TESTING.rst <../testing/TESTING.rst>`_.
   * - Guest
     - A virtual machine, started with QEMU, in which the legs run.
   * - Skip
     - A test that decides not to run because the environment lacks something it
       needs, such as a systemd host or an AppArmor kernel.
   * - TAP
     - The line-based output format the suite prints: ``ok``, ``not ok``, or
       ``ok ... # SKIP``.
