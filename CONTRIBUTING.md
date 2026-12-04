# Contributing to rustrun

Thanks for your interest in contributing!

## Note: Before writing a big patch

If you plan to contribute a large change, please get in touch *before*
submitting a pull request by e.g. filing an issue describing your proposed
change. This will help ensure alignment.

## Note: AI-generated contributions

If a pull request is clearly AI-driven, with little thought or understanding
put into it by its author, maintainers may just close it and work on an
alternative fix themselves.  Iterating on a fix directly with an AI model is
easier and faster than doing it by proxy through review comments on a pull
request.

If you use AI tools, make sure you understand the change, have tested it, and
can explain and defend the design choices in it.

## Background knowledge

The product OCI runtime is written in **Rust** (edition 2024). Frozen
acceptance tests remain Python and C. Familiarity with Linux containers
(namespaces, cgroups, capabilities, seccomp) matters more than any single
language.

## Development environment

You need a Linux environment (container, VM, or bare metal). macOS hosts can
drive the suite through Docker/OrbStack (`./testing/tests/run-rust-tests-docker.sh`).

### Building (Cargo — primary)

```bash
cargo build --release -p rustrun --features seccomp,systemd,criu
./target/release/rustrun --version
```

First-party crates use `#![forbid(unsafe_code)]` except `libcrun-sys`
(syscalls) and `libcrun-capi` (public `libcrun.h` ABI). See
[RUST_CODING.md](RUST_CODING.md) and [AGENTS.md](AGENTS.md).

### Automake install wrapper

```bash
cd testing
./autogen.sh
./configure --prefix=/usr
make -j "$(nproc)"
sudo make install
```

The Automake rig lives in `testing/`. `make install` installs the Rust product
binary (`rustrun`) and nothing else. Frozen C unit tests still compile a
test-only Automake library (`libcrun_testing.la`); they are not the product
path.

## Testing

Drive the frozen Python suite at the Rust binary (suite unmodified):

```bash
./testing/tests/run-rust-tests-docker.sh --smoke
# or on Linux:
OCI_RUNTIME=$PWD/target/release/rustrun python3 testing/tests/test_commands.py
```

Rust unit tests:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Automake `make check` still runs the frozen Python + C unit suites when a
full configure tree is present.

## Code linting

- Rust: `cargo fmt`, `cargo clippy -D warnings`
- Remaining C under `testing/tests/`: `make clang-format`

## Man pages

The man pages are generated from `testing/rustrun.1.md` and `testing/krun.1.md` and kept in
git. After changing either of these files, run

```bash
make generate-man
```

(which requires [go-md2man](https://github.com/cpuguy83/go-md2man)) and
commit the updated man page together with its source.

## Submitting a patch

The podman project has some [generic useful guidance](https://github.com/containers/podman/blob/main/CONTRIBUTING.md#submitting-pull-requests);
like that project, a "Developer Certificate of Origin" is required.

### Sign your PRs

The sign-off is a line at the end of the explanation for the patch. Your
signature certifies that you wrote the patch or otherwise have the right to pass
it on as an open-source patch. The rules are simple: if you can certify
the below (from [developercertificate.org](https://developercertificate.org/)):

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.
660 York Street, Suite 102,
San Francisco, CA 94110 USA

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.

Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

Then you just add a line to every git commit message:

    Signed-off-by: Joe Smith <joe.smith@email.com>

Use your real name (sorry, no pseudonyms or anonymous contributions.)

If you set your `user.name` and `user.email` git configs, you can sign your
commit automatically with `git commit -s`.

### Git commit style

Please look at `git log` and match the commit log style, which is very
similar to the
[Linux kernel](https://git.kernel.org/cgit/linux/kernel/git/torvalds/linux.git).

1. Title
    - Specify the context or category of the changes e.g. `lib` for library changes, `docs` for document changes, `bin/<command-name>` for command changes, etc.
    - Begin the title with the first letter of the first word capitalized.
    - Aim for less than 50 characters, otherwise 72 characters max.
    - Do not end the title with a period.
    - Use an [imperative tone](https://en.wikipedia.org/wiki/Imperative_mood).
2. Body
    - Separate the body with a blank line after the title.
    - Begin a paragraph with the first letter of the first word capitalized.
    - Each paragraph should be formatted within 72 characters.
    - Content should be about what was changed and why this change was made.
    - If your commit fixes an issue, the commit message should end with `Closes: #<number>`.

Commit Message example:

```bash
<context>: Less than 50 characters for subject title

A paragraph of the body should be within 72 characters.

This paragraph is also less than 72 characters.
```
