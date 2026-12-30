# Build this only in the disposable GitHub runner using the imported,
# checksum-verified release rootfs. Installation uses the stock signed feeds.
ARG ROOTFS=vgw-canary-openwrt:base
FROM ${ROOTFS}
ARG FORMAT
COPY openwrt-deps.sh /tmp/vgw-ci/deps.sh
COPY --chmod=0755 openwrt-wget.sh /tmp/vgw-ci/wget
RUN PATH="/tmp/vgw-ci:$PATH" /bin/sh /tmp/vgw-ci/deps.sh "$FORMAT" \
    && rm /tmp/vgw-ci/deps.sh /tmp/vgw-ci/wget && rmdir /tmp/vgw-ci
CMD ["/bin/true"]
