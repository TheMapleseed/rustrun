# Engine compliance scripts (additive)

Curated Podman/Docker-shaped shell scripts that exercise the **default**
`rustrun` binary. These do **not** replace the frozen OCI Python suite under
`tests/test_*.py`.

Run via:

```bash
./tests/run-rust-engine-smoke-docker.sh
./tests/engine/run-corpus-docker.sh
```

Scripts assume Linux + root (or pasta for rootless bridge) and network access
for registry pulls.
