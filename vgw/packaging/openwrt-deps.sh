#!/bin/sh
# These are runtime dependencies for a disposable CI root, from signed feeds.
set -eu
set -- "$1" openssl-util python3 asterisk asterisk-pjsip asterisk-res-http-websocket \
    asterisk-res-ari asterisk-res-ari-events asterisk-res-ari-channels \
    asterisk-res-ari-bridges asterisk-app-stasis asterisk-bridge-simple asterisk-res-sorcery asterisk-res-pjproject \
    asterisk-res-stasis asterisk-res-stasis-answer asterisk-res-stasis-playback asterisk-res-stasis-snoop \
    asterisk-res-stasis-recording \
    asterisk-res-srtp asterisk-res-rtp-asterisk asterisk-res-rtp-multicast asterisk-chan-rtp
format=$1
shift
case "$format" in
  apk)
    # Asterisk 23 requires res_websocket_client to load res_ari, but the
    # OpenWrt 25.12 res-ari package does not declare the dependency.
    apk add --no-scripts "$@" asterisk-res-websocket-client
    ;;
  ipk)
    mkdir -p /var/lock
    opkg update
    opkg install "$@"
    ;;
  *) exit 2 ;;
esac
