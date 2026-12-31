#!/bin/sh
# CI only. OpenWrt's wget is uclient-fetch. Retry a transfer, never an install.
set +x
umask 077
set -eu

# apk reads -O - as a stream: it must never see a failed attempt's prefix.
# opkg supplies its own -O file, which uclient-fetch truncates on each fetch
# and opkg only consumes after a successful exit.
work=$(mktemp -d "${TMPDIR:-/tmp}/vgw-fetch.XXXXXX")
trap 'rm -f "$work/body" "$work/status"; rmdir "$work"' EXIT
trap 'exit 1' HUP INT TERM

# Both package managers pass -q first. Capture diagnostics privately instead:
# exit 8 alone cannot distinguish a temporary server failure from a bad URL.
case "${1:-}" in -q|--quiet) shift ;; esac

for delay in 2 4 0; do
    if uclient-fetch "$@" >"$work/body" 2>"$work/status"; then
        cat "$work/body"
        exit 0
    else
        status=$?
    fi
    case "$status" in
        4) reason=network ;;
        8)
            # Only trust the final, exact status line from uclient-fetch.
            case "$(tail -n 1 "$work/status")" in
                'HTTP error 500'|'HTTP error 502'|'HTTP error 503'|'HTTP error 504') reason=server ;;
                *) exit "$status" ;;
            esac ;;
        *) exit "$status" ;;
    esac
    if [ "$delay" -eq 0 ]; then exit "$status"; fi
    printf '%s OpenWrt feed transfer interrupted (%s); retrying in %ss\n' \
        "$(date -u +%FT%TZ)" "$reason" "$delay" >&2
    sleep "$delay"
done
