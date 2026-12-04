{ lib
, stdenv
, glibc
, rustPlatform
, pkg-config
, enableCriu
, enableSystemd
, libcap
, libseccomp
, libsystemd
, json_c
, criu
}:
let
  cargoFeatures = lib.concatStringsSep "," (
    [ "seccomp" ]
    ++ lib.optional enableSystemd "systemd"
    ++ lib.optional enableCriu "criu"
  );
  # The Rust target of this package (differs from the build host when cross-compiling).
  target = stdenv.hostPlatform.rust.rustcTarget;
in rustPlatform.buildRustPackage {
  pname = "rustrun";
  version = (lib.importTOML ../crates/rustrun/Cargo.toml).package.version;
  src = ./..;

  # Every crate is vendored from Cargo.lock, so the build never touches the
  # network. The Nix sandbox does not allow network access during a build.
  cargoLock.lockFile = ../Cargo.lock;
  doCheck = false;

  # Only the final rustrun link gets the static flags, so dependencies and
  # build scripts stay dynamically linked and can run on the build host.
  # The binary links glibc statically: it runs on any Linux system and
  # inside the scratch container image.
  buildPhase = ''
    runHook preBuild
    cargo rustc --release --offline --target ${target} -p rustrun --bin rustrun \
      --features "${cargoFeatures}" \
      -- -C target-feature=+crt-static \
      -C link-arg=-L${glibc.static}/lib
    runHook postBuild
  '';
  installPhase = ''
    runHook preInstall
    install -Dm755 target/${target}/release/rustrun $out/bin/rustrun
    runHook postInstall
  '';

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [
    libcap
    libseccomp
    libsystemd
  ] ++ lib.optionals enableCriu [ criu ];
}
