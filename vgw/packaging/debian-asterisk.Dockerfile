# Disposable source build; only the staged program and runtime libraries go
# in the final test image. This image is not an asset of a VGW release.
ARG DEBIAN=debian:bookworm-slim@sha256:c67e92c8099ba22853ab4cfda7cfb494d253d6012ca82dee98ba8976772af018
FROM ${DEBIAN} AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libcap2 libcurl4 libedit2 libjansson4 libncurses6 \
    libsqlite3-0 libssl3 libstdc++6 libsrtp2-1 libuuid1 libxml2 openssl python3 zlib1g && \
    rm -rf /var/lib/apt/lists/*

FROM runtime AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential bzip2 curl file libcap-dev libcurl4-openssl-dev libedit-dev \
    libncurses-dev libsqlite3-dev libssl-dev libsrtp2-dev libxml2-dev pkg-config uuid-dev zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /recipe
COPY asterisk.py asterisk.json asterisk.modules packages.py go-version openwrt.json ./
ARG ASTERISK_TRACK=pinned
RUN case "$ASTERISK_TRACK" in current) set -- --follow-upstream ;; pinned|numeric-only) set -- ;; *) exit 2 ;; esac && \
    python3 -B asterisk.py fetch --inputs /inputs "$@"
RUN --network=none case "$ASTERISK_TRACK" in current) set -- --follow-upstream ;; numeric-only) set -- --numeric-only-pjsip ;; pinned) set -- ;; *) exit 2 ;; esac && \
    python3 -B asterisk.py build --inputs /inputs --work /work --stage /stage "$@"

FROM runtime AS pbx
# Do not copy the staging tree's /var/run over Debian's /run symlink.
COPY --from=builder /stage/usr/ /usr/
COPY --from=builder /stage/var/lib/asterisk/ /var/lib/asterisk/
RUN ldconfig && /usr/sbin/asterisk -V
CMD ["/usr/sbin/asterisk", "-V"]
