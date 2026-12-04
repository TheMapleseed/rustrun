# rustrun container image.
#
# CI builds this file for every release tag from the static release binaries
# (image-context/rustrun-linux-<TARGETARCH>), so the image holds only the
# rustrun binary. Other images can take the binary without installing anything:
#
#   COPY --from=ghcr.io/themapleseed/rustrun:<tag> /usr/local/bin/rustrun /usr/local/bin/rustrun
FROM scratch
ARG TARGETARCH
COPY --chmod=0755 rustrun-linux-${TARGETARCH} /usr/local/bin/rustrun
ENTRYPOINT ["/usr/local/bin/rustrun"]
