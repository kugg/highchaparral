# Build this only in the disposable GitHub runner using the imported,
# checksum-verified release rootfs. Installation uses the stock signed feeds.
ARG ROOTFS=vgw-canary-openwrt:base
FROM ${ROOTFS}
ARG FORMAT
COPY openwrt-deps.sh /tmp/vgw-openwrt-deps.sh
RUN /bin/sh /tmp/vgw-openwrt-deps.sh "$FORMAT" && rm /tmp/vgw-openwrt-deps.sh
CMD ["/bin/true"]
