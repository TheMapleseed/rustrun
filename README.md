<p align="center">
  <img src="docs/crun.svg" width="450" height="450">
</p>

[![Coverity Status](https://scan.coverity.com/projects/17787/badge.svg)](https://scan.coverity.com/projects/giuseppe-crun)
[![CodeQL](https://github.com/containers/crun/workflows/CodeQL/badge.svg)](https://github.com/containers/crun/actions?query=workflow%3ACodeQL)

# rustrun

A fast and low-memory footprint OCI Container Runtime written in
**Rust** (edition 2024).

**rustrun** conforms to the OCI Container Runtime specifications
(<https://github.com/opencontainers/runtime-spec>). It also builds a
`crun` binary alias for drop-in use with Podman/CRI-O/containerd.

**Today:** drop-in OCI runtime (what Podman/CRI-O/containerd exec).  
**Future:** optional pure-Rust full stack (images + net + UX) in the same
project — see [docs/FULL_STACK_FUTURE.md](docs/FULL_STACK_FUTURE.md).

## Documentation

The user documentation is available [here](crun.1.md).

Conversion / purity notes: [RUST_CONVERSION.md](RUST_CONVERSION.md).  
Agent / layout rules: [AGENTS.md](AGENTS.md).

## Build

The product OCI runtime is the pure Rust binary in `crates/rustrun`
(`#![forbid(unsafe_code)]` in first-party crates; no FFI into historic crun C).

### Cargo (primary)

```console
$ cargo build --release -p rustrun --features seccomp,systemd,criu
$ ./target/release/rustrun --version
$ ./target/release/crun --version   # OCI drop-in alias
```

Point the frozen C/Python suites at this binary (suite itself unmodified):

```console
$ ./tests/run-rust-tests-docker.sh --smoke   # Linux / Docker harness
$ OCI_RUNTIME=$PWD/target/debug/rustrun python3 tests/test_commands.py
```

Conversion tracking: [RUST_CONVERSION.md](RUST_CONVERSION.md),
[RUST_CONVERSION_TODO.md](RUST_CONVERSION_TODO.md).

### Automake install wrapper

`make install` builds and installs the Rust product binary (requires `cargo`
on `PATH`). Override features with `CRUN_CARGO_FEATURES` (default
`seccomp,systemd,criu`):

```console
$ ./autogen.sh
$ ./configure
$ make
$ sudo make install
```

Frozen C unit-test sources live under `tests/libcrun/` (not the product
path). Python/Lua bindings link the Rust `libcrun` C ABI
(`crates/libcrun-capi`, `make rust-libcrun`).

## Releases

Official releases of crun are available on the
[releases](https://github.com/containers/crun/releases) page.

All release artifacts are signed by one of the keys listed in the
[`crun.keyring`](crun.keyring) file in the root of this repository.  To
verify a release artifact:

```console
$ gpg --no-default-keyring --keyring ./crun.gpg --import crun.keyring
$ gpg --no-default-keyring --keyring ./crun.gpg --verify crun-1.29.1.tar.zst.asc crun-1.29.1.tar.zst
```

## Why another implementation?

While most of the tools used in the Linux containers ecosystem are
written in Go, a systems language is a better fit for a lower level tool
like a container runtime. runc, the most used implementation of the OCI
runtime specs written in Go, re-execs itself and uses a module written in C
for setting up the environment before the container process starts.

crun aims to be also usable as a library that can be easily included in
programs without requiring an external process for managing OCI
containers.

## Performance

crun is faster than runc and has a much lower memory footprint.

This is the elapsed time on my machine for running sequentially 100
containers, the containers run `/bin/true`:

|               |    crun |   runc |       % |
| ------------- | ------: | -----: | ------: |
| 100 /bin/true | 0:01.69 | 0:3.34 | \-49.4% |

crun requires fewer resources, so it is also possible to set stricter
limits on the memory allowed in the container:

```console
# podman --runtime /usr/bin/runc run --rm --memory 4M fedora echo it works
Error: container_linux.go:346: starting container process caused "process_linux.go:327: getting pipe fds for pid 13859 caused \"readlink /proc/13859/fd/0: no such file or directory\"": OCI runtime command not found error

# podman --runtime /usr/bin/crun run --rm --memory 512k fedora echo it works
it works
```

## Dependencies

### Product (Rust) build

```console
$ # Fedora
$ sudo dnf install -y cargo rust gcc libseccomp-devel systemd-devel libcap-devel
```

Cargo features of interest: `seccomp`, `systemd`, `criu`, `wasm`, `wasmer`,
`spin`, `krun`, …

### Legacy Automake / C tree (optional)

These dependencies are required when rebuilding the legacy C sources or
generating libocispec parsers for C unit tests:

#### Fedora

```console
$ sudo dnf install -y \
    autoconf automake gcc git-core glibc-static \
    libcap-devel libseccomp-devel libtool make pkg-config \
    python python-libmount systemd-devel json-c-devel
```

#### RHEL/CentOS Stream 9

```console
$ sudo dnf config-manager --set-enabled crb
$ sudo dnf install -y \
    autoconf automake gcc git-core glibc-static \
    libcap-devel libseccomp-devel libtool make pkg-config \
    python python-libmount systemd-devel json-c-devel
```

#### RHEL/CentOS Stream 10

```console
$ sudo dnf config-manager --set-enabled crb
$ sudo dnf install -y \
    autoconf automake gcc git-core glibc-static \
    libcap-devel libseccomp-devel libtool make pkg-config \
    python python-libmount systemd-devel
```

#### Ubuntu

```console
$ sudo apt-get install -y make git gcc build-essential pkgconf libtool \
   libsystemd-dev libprotobuf-c-dev libcap-dev libseccomp-dev libjson-c-dev \
   autoconf python3 automake
```

#### Alpine

```console
# apk add gcc automake autoconf libtool gettext pkgconf git make musl-dev \
    python3 libcap-dev libseccomp-dev json-c-dev argp-standalone
```

#### Tumbleweed

```console
# zypper install make automake autoconf gettext libtool gcc libcap-devel \
systemd-devel libjson-c-devel libseccomp-devel python3 \
glibc-static;
```

Note that Tumbleweed requires you to specify libseccomp's header file location
as a compiler flag.

```console
# ./autogen.sh
# ./configure CFLAGS='-I/usr/include/libseccomp'
# make
```

### Shared Libraries

The Automake build can still produce a shared C `libcrun` with
`./configure --enable-shared` for legacy consumers. The installed product
`crun` binary itself is the Rust crate.

## Static build

It is possible to build a statically linked binary of crun by using the
officially provided
[nix](https://nixos.org/nixos/packages.html?attr=crun&channel=unstable&query=crun)
package and the derivation of it [within this repository](nix/). The
builds are completely reproducible and will create a x86\_64/amd64
stripped ELF binary for [glibc](https://www.gnu.org/software/libc).

### Nix

To build the binaries by locally installing the nix package manager:

```console
$ curl -L https://nixos.org/nix/install | sh
$ git clone --recursive https://github.com/containers/crun.git && cd crun
$ nix --extra-experimental-features "nix-command flakes" build "path:.#crun-static-amd64"
$ ./result/bin/crun --version
```

### Ansible

An [Ansible Role](https://github.com/alvistack/ansible-role-crun) is
also available to automate the installation of the above statically
linked binary on its supported OS:

```console
$ sudo su -
# mkdir -p ~/.ansible/roles
# cd ~/.ansible/roles
# git clone https://github.com/alvistack/ansible-role-crun.git crun
# cd ~/.ansible/roles/crun
# pip3 install --upgrade --ignore-installed --requirement requirements.txt
# molecule converge
# molecule verify
```

## Lua bindings

A Lua binding is available. See [the README](lua/README.md) for more information.
