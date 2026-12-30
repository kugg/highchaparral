#!/bin/sh
# CI only. OpenWrt's wget is uclient-fetch. Retry a transfer, never an install.
set +x
umask 077
set -eu

# apk reads -O - as a stream: it must never see a failed attempt's prefix.
# opkg supplies its own -O file, which uclient-fetch truncates on each fetch
# and opkg only consumes after a successful exit.
output=$(mktemp "${TMPDIR:-/tmp}/vgw-fetch.XXXXXX")
trap 'rm -f "$output"' EXIT
trap 'exit 1' HUP INT TERM

for delay in 2 4 0; do
    if uclient-fetch "$@" >"$output"; then
        cat "$output"
        exit 0
    else
        status=$?
    fi
    # 4 is a network failure. In particular, never retry TLS or HTTP errors.
    if [ "$status" -ne 4 ] || [ "$delay" -eq 0 ]; then
        exit "$status"
    fi
    printf '%s OpenWrt feed transfer interrupted; retrying in %ss\n' \
        "$(date -u +%FT%TZ)" "$delay" >&2
    sleep "$delay"
done
