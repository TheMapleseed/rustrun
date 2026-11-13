{ stdenv
, pkgs
, enableCriu
, enableSystemd
, libcap
, libseccomp
, libsystemd
, json_c
, criu
}:
with pkgs; let
  cargoFeatures = lib.concatStringsSep "," (
    [ "seccomp" ]
    ++ lib.optional enableSystemd "systemd"
    ++ lib.optional enableCriu "criu"
  );
in stdenv.mkDerivation {
  name = "crun";
  src = ./..;
  vendorSha256 = null;
  doCheck = false;
  enableParallelBuilding = true;
  outputs = [ "out" ];
  nativeBuildInputs = with buildPackages; [
    bash
    cargo
    git
    pkg-config
    python3
    rustc
    which
  ];
  buildInputs = [
      glibc
    ] ++ [
      libcap
      libseccomp
      libsystemd
    ] ++ lib.optionals enableCriu [ criu ];
  # Product binary is pure Rust (`crates/rustrun`).
  buildPhase = ''
    export CARGO_HOME=$NIX_BUILD_TOP/.cargo
    export CARGO_TARGET_DIR=$NIX_BUILD_TOP/target
    mkdir -p "$CARGO_HOME"
    cargo build --release -p rustrun --features "${cargoFeatures}"
  '';
  installPhase = ''
    install -Dm755 $CARGO_TARGET_DIR/release/rustrun $out/bin/rustrun
    install -Dm755 $CARGO_TARGET_DIR/release/crun $out/bin/crun
  '';
}
