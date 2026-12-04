DIST_SUBDIRS = libocispec
SUBDIRS = libocispec
ACLOCAL_AMFLAGS = -I m4

# The warning flags detected by configure.  automake puts AM_CFLAGS before
# CFLAGS, so the user can still override any of them.
AM_CFLAGS = $(WARN_CFLAGS)

WD := $(shell pwd)
# outdir is needed by the make_srpm build type on Fedora copr
# https://docs.pagure.org/copr.copr/user_documentation.html#make-srpm
outdir ?= $(WD)

RPM_OPTS ?= --define "_sourcedir $(WD)" --define "_specdir $(WD)" --define "_builddir $(WD)" --define "_srcrpmdir $(outdir)" --define "_rpmdir $(outdir)" --define "_buildrootdir $(WD)/.build" rpm/crun.spec

# Clean any safe.directory values added to global gitconfig because of srpm and
# rpm target runs
clean-global-gitconfig:
	$(shell git config --global --unset-all safe.directory $(shell pwd)/libocispec)
	$(shell git config --global --unset-all safe.directory $(shell pwd)/rpm)
	$(shell git config --global --unset-all safe.directory /crun)

srpm:
	echo $(VERSION)
	$(MAKE) -C rpm tarball-prep
	rpmbuild -bs $(RPM_OPTS) rpm/crun.spec
	$(MAKE) clean-global-gitconfig

rpm: srpm
	rpmbuild -ba $(RPM_OPTS) rpm/crun.spec
	$(MAKE) clean-global-gitconfig

# Installed libcrun comes from crates/libcrun-capi (see rust-libcrun /
# install-exec-local). C sources remain only for frozen unit tests via
# libcrun_testing.la (M5.4 transitional).
check_LTLIBRARIES = libcrun_testing.la

libcrun_SOURCES = tests/libcrun/utils.c \
		tests/libcrun/string_map.c \
		tests/libcrun/ring_buffer.c \
		tests/libcrun/cgroup-cgroupfs.c \
		tests/libcrun/cgroup-resources.c \
		tests/libcrun/cgroup-setup.c \
		tests/libcrun/cgroup-systemd.c \
		tests/libcrun/cgroup-utils.c \
		tests/libcrun/cgroup.c \
		tests/libcrun/chroot_realpath.c \
		tests/libcrun/cloned_binary.c \
		tests/libcrun/container.c \
		tests/libcrun/features.c \
		tests/libcrun/criu.c \
		tests/libcrun/custom-handler.c \
		tests/libcrun/ebpf.c \
		tests/libcrun/handlers/handler-utils.c \
		tests/libcrun/handlers/krun.c \
		tests/libcrun/handlers/mono.c \
		tests/libcrun/handlers/spin.c \
		tests/libcrun/handlers/wasmedge.c \
		tests/libcrun/handlers/wasmer.c \
		tests/libcrun/handlers/wasmtime.c \
		tests/libcrun/handlers/wamr.c \
		tests/libcrun/intelrdt.c \
		tests/libcrun/io_priority.c \
		tests/libcrun/linux.c \
		tests/libcrun/mount_flags.c \
		tests/libcrun/scheduler.c \
		tests/libcrun/mempolicy.c \
		tests/libcrun/seccomp.c \
		tests/libcrun/seccomp_notify.c \
		tests/libcrun/signals.c \
		tests/libcrun/status.c \
		tests/libcrun/net_device.c \
		tests/libcrun/terminal.c

# Legacy C libcrun sources (unit tests / optional --enable-crun). The product
# OCI runtime binary is pure Rust (`crates/rustrun` → $(bindir)/crun).
libcrun_SOURCES += tests/libcrun/error.c \
		tests/libcrun/context.c \
		tests/libcrun/spec.c \
		tests/libcrun/container_load.c

libocispec/libocispec.la:
	$(MAKE) $(AM_MAKEFLAGS) -C libocispec libocispec.la

if HAVE_EMBEDDED_BLAKE3
libcrun_SOURCES += tests/libcrun/blake3/blake3.c \
		tests/libcrun/blake3/blake3_portable.c
endif

if ENABLE_LIBCRUN
include_HEADERS = tests/libcrun/libcrun.h
endif

# build a version with all the symbols visible for testing
libcrun_testing_la_SOURCES = $(libcrun_SOURCES)
# -I tests so `#include <libcrun/...>` and same-dir `"utils.h"` resolve after
# the M5.4 move of the frozen C library into tests/libcrun/.
libcrun_testing_la_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src -I $(abs_top_srcdir)/tests $(JSON_C_CFLAGS) -fvisibility=default -D CRUN_LIBDIR="\"$(CRUN_LIBDIR)\"" $(SANITIZER_CFLAGS)
if ENABLE_COVERAGE
libcrun_testing_la_CFLAGS += $(COVERAGE_CFLAGS)
libcrun_testing_la_LDFLAGS = $(COVERAGE_LDFLAGS) $(SANITIZER_LDFLAGS)
else
libcrun_testing_la_LDFLAGS = $(SANITIZER_LDFLAGS)
endif
libcrun_testing_la_LIBADD = libocispec/libocispec.la $(JSON_C_LIBS)

if PYTHON_BINDINGS
pyexec_LTLIBRARIES = python_crun.la
python_crun_la_SOURCES = python/crun_python.c
python_crun_la_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_srcdir)/tests $(PYTHON_CFLAGS)
python_crun_la_LDFLAGS = -avoid-version -module $(PYTHON_LDFLAGS)
# Pure-Rust libcrun C ABI (crates/libcrun-capi); FOUND_LIBS covers seccomp/etc.
python_crun_la_LIBADD = $(CRUN_RUST_LIBCRUN) $(PYTHON_LIBS) $(FOUND_LIBS) -lpthread -ldl -lm
python_crun_la_DEPENDENCIES = $(CRUN_RUST_LIBCRUN)
endif

if LUA_BINDINGS
luaexec_LTLIBRARIES = luacrun.la
luacrun_la_SOURCES = lua/lua_crun.c
luacrun_la_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_srcdir)/tests $(LUA_INCLUDE)
luacrun_la_LDFLAGS = -avoid-version -module
luacrun_la_LIBADD = $(CRUN_RUST_LIBCRUN) $(LUA_LIB) $(FOUND_LIBS) -lpthread -ldl -lm
luacrun_la_DEPENDENCIES = $(CRUN_RUST_LIBCRUN)

LUACRUN_CLEAN_VERSION = $(shell git describe --tags | sed 's/-g[0-9a-f]\{7,9\}//')

LUACRUN_RELEASE_VERSION = $(shell git describe --tags | sed 's/-[0-9]*-g[0-9a-f]\{7,9\}//')

LUACRUN_ROCKSPEC = luacrun-$(LUACRUN_CLEAN_VERSION).rockspec

$(LUACRUN_ROCKSPEC): lua/luacrun.rockspec
	sed -e 's/@RELEASEVERSION/$(LUACRUN_RELEASE_VERSION)/g' < lua/luacrun.rockspec | \
	sed -e 's/@CLEANVERSION/$(LUACRUN_CLEAN_VERSION)/g' > $@

LUACRUN_ROCK = luacrun-$(LUACRUN_CLEAN_VERSION).src.rock

$(LUACRUN_ROCK): dist-gzip $(LUACRUN_ROCKSPEC)
	rm -f $(LUACRUN_ROCK)
	mv "$(distdir).tar.gz" "crun-$(LUACRUN_RELEASE_VERSION).tar.gz"
	tar -xzf "crun-$(LUACRUN_RELEASE_VERSION).tar.gz" --transform="s/crun-$(VERSION)\(.*\)$$/crun-$(LUACRUN_RELEASE_VERSION)\1/"
	tar -czf "crun-$(LUACRUN_RELEASE_VERSION).tar.gz" "crun-$(LUACRUN_RELEASE_VERSION)"
	rm -rf "crun-$(LUACRUN_RELEASE_VERSION)"
	zip -j $(LUACRUN_ROCK) $(LUACRUN_ROCKSPEC) "crun-$(LUACRUN_RELEASE_VERSION).tar.gz"
	rm -f "crun-$(LUACRUN_RELEASE_VERSION).tar.gz"

dist-luarock: $(LUACRUN_ROCK)

endif

# Distribute the whole Cargo workspace tree (sources churn faster than a
# hand-maintained file list). Frozen C under tests/libcrun/ is listed below
# for headers/extras not covered by libcrun_SOURCES / check programs.
EXTRA_DIST = COPYING COPYING.libcrun README.rst TESTING.rst NEWS SECURITY.md THREAT_MODEL.md \
	RUST_CONVERSION.md RUST_CONVERSION_TODO.md RUST_CODING.md \
	Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml clippy.toml \
	crates \
	third_party \
	tests/libcrun/context.c tests/libcrun/container_load.c tests/libcrun/container_oci_bridge.c \
	tests/libcrun/features.c \
	build-aux/build-rust.sh docs/abi-checklist.md docs/annotations-inventory.md \
	docs/status-layout.md docs/cargo-license-audit.md tests/abi/smoke.c \
	tests/abi/check-libcrun-capi-symbols.sh \
	tests/libcrun/rust_scaffold.c tests/libcrun/error_vararg.c \
	crun.keyring rpm/crun.spec autogen.sh \
	tests/libcrun/blake3/blake3_impl.h tests/libcrun/blake3/blake3.h \
	tests/libcrun/seccomp_notify.h tests/libcrun/seccomp_notify_plugin.h \
	tests/libcrun/container.h tests/libcrun/seccomp.h tests/libcrun/ebpf.h \
	tests/libcrun/cgroup.h tests/libcrun/cgroup-cgroupfs.h \
	tests/libcrun/cgroup-internal.h \
	tests/libcrun/cgroup-resources.h tests/libcrun/cgroup-setup.h \
	tests/libcrun/cgroup-systemd.h tests/libcrun/cgroup-utils.h \
	tests/libcrun/custom-handler.h tests/libcrun/io_priority.h \
	tests/libcrun/handlers/handler-utils.h \
	tests/libcrun/linux.h tests/libcrun/utils.h tests/libcrun/error.h tests/libcrun/criu.h \
	tests/libcrun/scheduler.h tests/libcrun/mempolicy.h tests/libcrun/status.h tests/libcrun/terminal.h \
	tests/libcrun/mount_flags.h tests/libcrun/intelrdt.h tests/libcrun/ring_buffer.h tests/libcrun/string_map.h \
	tests/libcrun/json_gen_utils.h \
	tests/libcrun/net_device.h tests/libcrun/spec.h \
	tests/libcrun/syscalls.h \
	crun.1.md crun.1 libcrun.lds \
	krun.1.md krun.1 \
	lua/luacrun.rockspec lua/test_lua_bindings.lua \
	python/test_python_bindings.py

if !HAVE_EMBEDDED_BLAKE3
EXTRA_DIST += tests/libcrun/blake3/blake3.c \
		tests/libcrun/blake3/blake3_portable.c
endif

UNIT_TESTS = tests/tests_libcrun_utils tests/tests_libcrun_ring_buffer tests/tests_libcrun_errors tests/tests_libcrun_intelrdt tests/tests_libcrun_terminal tests/tests_libcrun_custom_handler tests/tests_libcrun_linux tests/tests_libcrun_signals tests/tests_libcrun_mount_flags tests/tests_libcrun_chroot_realpath tests/tests_libcrun_seccomp_notify tests/tests_libcrun_cgroup

# Product `crun` is Rust-only (rust-crun / install-exec-local). No C CLI binary.
# LDFLAGS shared by frozen C unit tests (formerly attached to the C crun binary).
# Named UNIT_TEST_LDFLAGS (not *_LDFLAGS program prefix) to avoid automake typo warnings.
if ENABLE_COVERAGE
UNIT_TEST_LDFLAGS = $(SANITIZER_LDFLAGS) $(COVERAGE_LDFLAGS)
else
UNIT_TEST_LDFLAGS = $(SANITIZER_LDFLAGS)
endif

check_PROGRAMS = $(UNIT_TESTS) tests/tests_libcrun_fuzzer tests/no_openat2

# tests/init is the container init the python tests run; it is the one thing
# here that has to be linked statically.
if BUILD_STATIC_TESTS
check_PROGRAMS += tests/init
endif

TESTS_LDADD = libcrun_testing.la $(FOUND_LIBS) $(JSON_C_LIBS)

tests_init_LDADD =
tests_init_LDFLAGS = -static-libgcc -all-static
tests_init_CFLAGS = $(WARN_CFLAGS) -g -O2
tests_init_SOURCES = tests/init.c

tests_no_openat2_LDADD =
tests_no_openat2_CFLAGS = $(WARN_CFLAGS) -g -O2
tests_no_openat2_SOURCES = tests/no_openat2.c

tests_tests_libcrun_utils_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_utils_SOURCES = tests/tests_libcrun_utils.c
tests_tests_libcrun_utils_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_utils_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_ring_buffer_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_ring_buffer_SOURCES = tests/tests_libcrun_ring_buffer.c
tests_tests_libcrun_ring_buffer_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_ring_buffer_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_intelrdt_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_intelrdt_SOURCES = tests/tests_libcrun_intelrdt.c
tests_tests_libcrun_intelrdt_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_intelrdt_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_fuzzer_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_fuzzer_SOURCES = tests/tests_libcrun_fuzzer.c
tests_tests_libcrun_fuzzer_LDADD = $(TESTS_LDADD) libocispec/libocispec.la $(JSON_C_LIBS)
tests_tests_libcrun_fuzzer_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_errors_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_errors_SOURCES = tests/tests_libcrun_errors.c
tests_tests_libcrun_errors_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_errors_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_terminal_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_terminal_SOURCES = tests/tests_libcrun_terminal.c
tests_tests_libcrun_terminal_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_terminal_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_custom_handler_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_custom_handler_SOURCES = tests/tests_libcrun_custom_handler.c
tests_tests_libcrun_custom_handler_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_custom_handler_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_linux_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_linux_SOURCES = tests/tests_libcrun_linux.c
tests_tests_libcrun_linux_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_linux_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_signals_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_signals_SOURCES = tests/tests_libcrun_signals.c
tests_tests_libcrun_signals_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_signals_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_mount_flags_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_mount_flags_SOURCES = tests/tests_libcrun_mount_flags.c
tests_tests_libcrun_mount_flags_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_mount_flags_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_chroot_realpath_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_chroot_realpath_SOURCES = tests/tests_libcrun_chroot_realpath.c
tests_tests_libcrun_chroot_realpath_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_chroot_realpath_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_seccomp_notify_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_seccomp_notify_SOURCES = tests/tests_libcrun_seccomp_notify.c
tests_tests_libcrun_seccomp_notify_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_seccomp_notify_LDFLAGS = $(UNIT_TEST_LDFLAGS)

tests_tests_libcrun_cgroup_CFLAGS = $(WARN_CFLAGS) -I $(abs_top_builddir)/libocispec/src -I $(abs_top_srcdir)/libocispec/src $(JSON_C_CFLAGS) -I $(abs_top_builddir)/tests -I $(abs_top_srcdir)/tests
tests_tests_libcrun_cgroup_SOURCES = tests/tests_libcrun_cgroup.c
tests_tests_libcrun_cgroup_LDADD = $(TESTS_LDADD)
tests_tests_libcrun_cgroup_LDFLAGS = $(UNIT_TEST_LDFLAGS)

TEST_EXTENSIONS = .py
PY_LOG_COMPILER = $(PYTHON)

# The cgroup manager the Python tests tell crun to use.  Override it on the
# command line to exercise a different backend, e.g. "make check
# CGROUP_MANAGER=systemd" (see the check-systemd target below).
CGROUP_MANAGER = cgroupfs
AM_TESTS_ENVIRONMENT = CGROUP_MANAGER='$(CGROUP_MANAGER)'; export CGROUP_MANAGER;

PY_LOG_DRIVER = env AM_TAP_AWK='$(AWK)' $(SHELL) $(top_srcdir)/build-aux/tap-driver.sh
LOG_DRIVER = env AM_TAP_AWK='$(AWK)' $(SHELL) $(top_srcdir)/build-aux/tap-driver.sh

PYTHON_TESTS = tests/test_capabilities.py \
	tests/test_cwd.py \
	tests/test_checkpoint_restore.py \
	tests/test_devices.py \
	tests/test_hostname.py \
	tests/test_domainname.py \
	tests/test_sysctl.py \
	tests/test_limits.py \
	tests/test_oci_features.py \
	tests/test_mempolicy.py \
	tests/test_mounts.py \
	tests/test_paths.py \
	tests/test_pid.py \
	tests/test_pid_file.py \
	tests/test_preserve_fds.py \
	tests/test_uid_gid.py \
	tests/test_rlimits.py \
	tests/test_tty.py \
	tests/test_hooks.py \
	tests/test_annotations.py \
	tests/test_update.py \
	tests/test_detach.py \
	tests/test_delete.py \
	tests/test_resources.py \
	tests/test_start.py \
	tests/test_exec.py \
	tests/test_seccomp.py \
	tests/test_time.py \
	tests/test_bpf_devices.py \
	tests/test_linux_features.py \
	tests/test_io_priority.py \
	tests/test_create.py \
	tests/test_cgroup_setup.py \
	tests/test_namespaces.py \
	tests/test_scheduler.py \
	tests/test_terminal.py \
	tests/test_commands.py \
	tests/test_net_device.py \
	tests/test_cgroup_resources.py \
	tests/test_error_handling.py \
	tests/test_null_config_values.py \
	tests/test_custom_handler.py

if BUILD_STATIC_TESTS
TESTS = $(PYTHON_TESTS) $(UNIT_TESTS)
else
# Without tests/init the python tests cannot run; the unit tests still can.
TESTS = $(UNIT_TESTS)
endif

# Run the whole test suite with openat2(2) forced to fail with ENOSYS.  This
# exercises the safe_openat() fallback used on kernels older than 5.6 and
# wherever a seccomp filter blocks openat2, which is otherwise never reached
# on a modern kernel.  Run it as root: without CAP_SYS_ADMIN the helper must
# set NO_NEW_PRIVS, which the test containers inherit.
check-no-openat2: tests/no_openat2$(EXEEXT)
	$(MAKE) $(AM_MAKEFLAGS) check TESTS_ENVIRONMENT='$(abs_top_builddir)/tests/no_openat2$(EXEEXT)'

# Run the whole test suite with the systemd cgroup manager.  The tests already
# know which of them are specific to one manager or the other, but without this
# they only ever run with the cgroupfs one.
check-systemd:
	$(MAKE) $(AM_MAKEFLAGS) check CGROUP_MANAGER=systemd

.version:
	$(AM_V_GEN)echo $(VERSION) > $@-t && mv $@-t $@

git-version.h: FORCE
	@if test -e $(abs_top_srcdir)/.tarball-git-version.h; then \
		cp $(abs_top_srcdir)/.tarball-git-version.h $@-t || { rm -f $@-t; exit 1; }; \
	elif test -e $(abs_top_srcdir)/.git; then \
		version=`$(AM__GEN)git --git-dir=$(abs_top_srcdir)/.git rev-parse HEAD`; \
		$(AM__GEN)printf "/* autogenerated.  */\n#ifndef GIT_VERSION\n# define GIT_VERSION \"%s\"\n#endif\n" $$version > $@-t || { rm -f $@-t; exit 1; }; \
	fi; \
	if test -e $@-t; then \
		if cmp -s $@-t $@; then rm -f $@-t; else mv $@-t $@; fi; \
	fi

FORCE:

nixpkgs:
	@nix --extra-experimental-features "nix-command flakes" flake update

dist-hook:
	$(AM_V_GEN)echo $(VERSION) > $(distdir)/.tarball-version
	$(AM__GEN)cp git-version.h $(distdir)/.tarball-git-version.h

EXTRA_DIST += docs/index.rst docs/getting-started.rst docs/TEST-ENVIRONMENT.rst tests/vm/checksums/Fedora-Cloud-41-1.4-x86_64-CHECKSUM tests/vm/checksums/ubuntu-noble-cloudimg-amd64.sha256
EXTRA_DIST += tests/vm/apparmor-leg.sh tests/vm/guest-run.sh tests/vm/rootless-leg.sh \
	tests/vm/start-vm.sh tests/vm/start-vm-ubuntu.sh tests/vm/crun-test-bpf.te \
	tests/vm/cloud-init/meta-data.in tests/vm/cloud-init/user-data.in \
	tests/vm/checksums/criu-4.3.1.tar.gz.sha256 tests/vm/checksums/criu.sha256
EXTRA_DIST += $(PYTHON_TESTS) tests/run_rootless_systemd.sh tests/tests_utils.py tests/tap.h build-aux/git-version-gen tests/libcrun/signals.perf tests/libcrun/mount_flags.perf \
	tests/run-rust-tests-docker.sh tests/run-rust-tests-docker-inner.sh \
	tests/run-rust-oci-validation-docker.sh tests/run-rust-oci-validation-docker-inner.sh \
	tests/run-rust-parity-compare-docker.sh tests/run-rust-parity-compare-docker-inner.sh \
	tests/run-rust-podman-docker.sh tests/run-rust-podman-docker-inner.sh \
	tests/run-rust-containerd-docker.sh tests/run-rust-containerd-docker-inner.sh
BUILT_SOURCES = .version git-version.h

CLEANFILES = crun.spec .version git-version.h $(LUACRUN_ROCKSPEC)

man1_MANS = crun.1

if ENABLE_KRUN
man1_MANS += krun.1
endif

# Product binary: pure Rust `crates/rustrun` (also emits `crun` alias).
# Override features with CRUN_CARGO_FEATURES (default matches typical distro OCI runtime).
CARGO ?= cargo
CRUN_CARGO_FEATURES ?= seccomp,systemd,criu
CARGO_TARGET_DIR ?= $(abs_top_builddir)/target
# Shared by Python/Lua bindings (LIBADD above) and rust-libcrun.
CRUN_RUST_LIBCRUN = $(CARGO_TARGET_DIR)/release/libcrun.a

.PHONY: rust-crun rust-libcrun rust-rustrun
# Frozen Python suite resolves `./crun` via get_crun_path() when
# OCI_RUNTIME is unset — keep a builddir symlink to the Rust binary.
rust-rustrun rust-crun:
	@command -v $(CARGO) >/dev/null 2>&1 || { \
	  echo "error: $(CARGO) not found; install Rust to build rustrun" >&2; \
	  exit 1; \
	}
	CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)" $(CARGO) build --release -p rustrun \
		--manifest-path "$(abs_top_srcdir)/Cargo.toml" \
		--features "$(CRUN_CARGO_FEATURES)"
	$(LN_S) -f "$(CARGO_TARGET_DIR)/release/rustrun$(EXEEXT)" "$(abs_top_builddir)/rustrun$(EXEEXT)"
	$(LN_S) -f "$(CARGO_TARGET_DIR)/release/crun$(EXEEXT)" "$(abs_top_builddir)/crun$(EXEEXT)"

rust-libcrun:
	@command -v $(CARGO) >/dev/null 2>&1 || { \
	  echo "error: $(CARGO) not found; install Rust to build libcrun-capi" >&2; \
	  exit 1; \
	}
	CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)" $(CARGO) build --release -p libcrun-capi \
		--manifest-path "$(abs_top_srcdir)/Cargo.toml" \
		--features "$(CRUN_CARGO_FEATURES)"

$(CARGO_TARGET_DIR)/release/libcrun.a: rust-libcrun

all-local: rust-crun

CLEANFILES += crun$(EXEEXT) rustrun$(EXEEXT)

install-exec-local: rust-rustrun
	$(MKDIR_P) "$(DESTDIR)$(bindir)"
	$(INSTALL_PROGRAM) "$(CARGO_TARGET_DIR)/release/rustrun$(EXEEXT)" \
		"$(DESTDIR)$(bindir)/rustrun$(EXEEXT)"
	$(INSTALL_PROGRAM) "$(CARGO_TARGET_DIR)/release/crun$(EXEEXT)" \
		"$(DESTDIR)$(bindir)/crun$(EXEEXT)"
if ENABLE_LIBCRUN
	$(MAKE) $(AM_MAKEFLAGS) rust-libcrun
	$(MKDIR_P) "$(DESTDIR)$(libdir)"
	$(INSTALL_DATA) "$(CRUN_RUST_LIBCRUN)" "$(DESTDIR)$(libdir)/libcrun.a"
	if test -f "$(CARGO_TARGET_DIR)/release/libcrun.so"; then \
		$(INSTALL_PROGRAM) "$(CARGO_TARGET_DIR)/release/libcrun.so" \
			"$(DESTDIR)$(libdir)/libcrun.so"; \
	fi
endif

install-exec-hook:
if ENABLE_KRUN
	$(LN_S) -f rustrun$(EXEEXT) $(DESTDIR)$(bindir)/krun$(EXEEXT)
endif
if ENABLE_WASM
	$(LN_S) -f rustrun$(EXEEXT) $(DESTDIR)$(bindir)/crun-wasm$(EXEEXT)
endif

uninstall-hook:
	rm -f $(DESTDIR)$(bindir)/rustrun$(EXEEXT)
	rm -f $(DESTDIR)$(bindir)/crun$(EXEEXT)
if ENABLE_LIBCRUN
	rm -f $(DESTDIR)$(libdir)/libcrun.a $(DESTDIR)$(libdir)/libcrun.so
endif
if ENABLE_KRUN
	rm -f $(DESTDIR)$(bindir)/krun$(EXEEXT)
endif
if ENABLE_WASM
	rm -f $(DESTDIR)$(bindir)/crun-wasm$(EXEEXT)
endif

MD2MAN = go-md2man

generate-man:
	$(MD2MAN) -in $(srcdir)/crun.1.md -out $(srcdir)/crun.1
	$(MD2MAN) -in $(srcdir)/krun.1.md -out $(srcdir)/krun.1

sync:
	(cd libocispec; git pull https://github.com/containers/libocispec main)

coverity:
	$(MAKE) $(AM_MAKEFLAGS) rust-crun

libcrun.rs: tests/libcrun/libcrun.h
	bindgen tests/libcrun/libcrun.h -- -I$(abs_top_srcdir)/tests  > $@

generate-rust-bindings: libcrun.rs

generate-signals.c: tests/libcrun/signals.perf
	${GPERF} --lookup-function-name libcrun_signal_in_word_set -m 100 --null-strings --pic -tCEG -S1 $< > tests/libcrun/signals.c

generate-mount_flags.c: tests/libcrun/mount_flags.perf
	${GPERF} --lookup-function-name libcrun_mount_flag_in_word_set -m 100 -tCEG -S1 $< > tests/libcrun/mount_flags.c

clang-format:
	$(srcdir)/build-aux/c-files.sh clang-format -style=file -i

shellcheck:
	$(srcdir)/build-aux/sh-files.sh shellcheck

validate-keyring:
	$(srcdir)/build-aux/keyring_validate.sh

shfmt:
	$(srcdir)/build-aux/sh-files.sh shfmt -w

# Static analysis with cppcheck.  Files copied into the source tree are not
# analyzed.  varFuncNullUB is suppressed since a bare NULL is used as the
# sentinel of the variadic helpers, and __has_attribute() is defined since
# cppcheck cannot evaluate it.  __builtin_expect() is reduced to its first
# argument because cppcheck 2.22 loses track of the value of a condition
# wrapped into it, reporting bogus null pointer dereferences after a
# LIKELY()/UNLIKELY() guard.
CPPCHECK_FLAGS = \
	--quiet --force --inline-suppr --error-exitcode=1 \
	--enable=warning,performance,portability \
	--suppress=varFuncNullUB \
	-D__has_attribute\(x\)=0 \
	'-D__builtin_expect(x,y)=(x)' \
	-i $(srcdir)/tests/libcrun/blake3 \
	-I $(builddir) -I $(srcdir)/tests -I $(srcdir)/libocispec/src -I $(srcdir)/libocispec

cppcheck:
	cppcheck $(CPPCHECK_FLAGS) $(srcdir)/tests/libcrun $(srcdir)/tests/*.c $(srcdir)/contrib/*.c

# Code coverage targets
if ENABLE_COVERAGE

# Clean coverage data
coverage-clean:
	@rm -rf docs/coverage coverage.info coverage.xml
	@find . -name "*.gcda" -delete
	@find . -name "*.gcno" -delete

# Reset coverage counters
coverage-reset:
	@if test -n "$(LCOV)"; then \
		$(LCOV) --zerocounters --directory .; \
	fi

# Run tests and collect coverage data
coverage-check: coverage-reset
	@echo "Running tests for coverage (single-threaded to avoid race conditions)..."
	$(MAKE) -j1 check
	@echo "Collecting coverage data..."

# Generate HTML coverage report (preferred method with lcov)
coverage-html: coverage-check
	@if test -n "$(LCOV)"; then \
		echo "Generating coverage report with lcov..."; \
		$(LCOV) --capture --directory . --output-file coverage.info; \
		$(LCOV) --remove coverage.info '/usr/*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/libocispec/*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/tests/test_*.py*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/tests/init*' --output-file coverage.info; \
		genhtml coverage.info --output-directory docs/coverage; \
		echo "Coverage report generated in docs/coverage/index.html"; \
	elif test -n "$(GCOVR)"; then \
		echo "Generating coverage report with gcovr..."; \
		$(GCOVR) --html --html-details -o coverage.html \
			--exclude '/usr/.*' --exclude '.*/libocispec/.*' --exclude '.*/tests/test_.*\.py.*' --exclude '.*/tests/init.*'; \
		echo "Coverage report generated in coverage.html"; \
	else \
		echo "Generating coverage report with gcov..."; \
		mkdir -p docs/coverage; \
		for src in $(libcrun_SOURCES); do \
			if test -f "$${src}.gcno"; then \
				$(GCOV) -o . $$src || true; \
			fi; \
		done; \
		mv *.gcov docs/coverage/ 2>/dev/null || true; \
		echo "Coverage files generated in docs/coverage/"; \
	fi

# Generate XML coverage report (for CI tools)
coverage-xml: coverage-check
	@if test -n "$(GCOVR)"; then \
		echo "Generating XML coverage report with gcovr..."; \
		$(GCOVR) --xml -o coverage.xml \
			--exclude '/usr/.*' --exclude '.*/libocispec/.*' --exclude '.*/tests/test_.*\.py.*' --exclude '.*/tests/init.*'; \
		echo "Coverage report generated in coverage.xml"; \
	elif test -n "$(LCOV)"; then \
		echo "Generating XML coverage report with lcov..."; \
		$(LCOV) --capture --directory . --output-file coverage.info; \
		$(LCOV) --remove coverage.info '/usr/*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/libocispec/*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/tests/test_*.py*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/tests/init*' --output-file coverage.info; \
		echo "Coverage data collected in coverage.info"; \
	else \
		echo "XML coverage requires gcovr or lcov"; \
		exit 1; \
	fi

# Generate coverage summary
coverage-summary: coverage-check
	@if test -n "$(LCOV)"; then \
		echo "Coverage summary (lcov):"; \
		$(LCOV) --capture --directory . --output-file coverage.info; \
		$(LCOV) --remove coverage.info '/usr/*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/libocispec/*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/tests/test_*.py*' --output-file coverage.info; \
		$(LCOV) --remove coverage.info '*/tests/init*' --output-file coverage.info; \
		$(LCOV) --summary coverage.info; \
	elif test -n "$(GCOVR)"; then \
		echo "Coverage summary (gcovr):"; \
		$(GCOVR) --exclude '/usr/.*' --exclude '.*/libocispec/.*' --exclude '.*/tests/test_.*\.py.*' --exclude '.*/tests/init.*'; \
	else \
		echo "Coverage summary requires lcov or gcovr"; \
	fi

# Multi-environment coverage (requires root)
# Runs tests in multiple environments to maximize coverage
coverage-multi-env:
	@if test $$(id -u) -ne 0; then \
		echo "Error: coverage-multi-env requires root"; \
		exit 1; \
	fi
	$(PYTHON) $(srcdir)/tests/run_coverage_multi_env.py

else

coverage-clean:
	@echo "Coverage support not enabled. Reconfigure with --enable-coverage"

coverage-reset coverage-check coverage-html coverage-xml coverage-summary coverage-multi-env:
	@echo "Coverage support not enabled. Reconfigure with --enable-coverage"

endif

clean-local: coverage-clean

# Coverage targets must not run in parallel due to race conditions in .gcda file writes
.NOTPARALLEL: coverage-reset coverage-check coverage-html coverage-xml coverage-summary coverage-multi-env

.PHONY: check-no-openat2 check-systemd coverity generate-man sync generate-rust-bindings generate-signals.c generate-mount_flags.c clang-format shellcheck validate-keyring shfmt cppcheck coverage-clean coverage-reset coverage-check coverage-html coverage-xml coverage-summary coverage-multi-env
