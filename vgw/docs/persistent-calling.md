# Persistent provider calling

`vgw --serve --call-config …` runs a provider registration and a single direct ATA
line in one process. A provider INVITE for the configured extension on the
registered TLS connection rings the ATA. Dialing an allowlisted number on that
ATA starts an outbound provider dialog after fresh SIP Digest authentication.
The ATA can use PCMA or PCMU. The provider leg uses PCMA over SDES-SRTP. VGW
decodes 20-ms G.711 frames to PCM and independently re-encodes and packetizes
them on the receiving leg, including calls with the same codec on both sides.

## Provision the line

Use the existing protected upstream config and trust profile. `UPSTREAM_USERNAME`
is the provider authentication username; `PROVIDER_EXTENSION` below is the numeric
address of record. Identify the ATA's fixed source address and port and the actual
provider media IPs from operator-approved network configuration. This profile
expects the registrar to deliver INVITEs over the client-initiated REGISTER
connection and to use the registered local Contact. Use an isolated voice LAN
and a separate provider-facing subnet. Verify that the provider can reach the
provider-facing IPv4 address VGW advertises in SDP. Address translation and
provider media source learning are outside this profile.

Add an owner-protected file, using the same ownership and mode rules as the
upstream config. The ordered keys below are an inactive template; replace the
addresses, IDs and password with the approved line's values before starting it.

```ini
ATA_BIND=192.168.10.1:5060
ATA_PEER=192.168.10.2:5060
ATA_USER=1001
ATA_PASSWORD=<independent-random-line-password>
ATA_CODEC=pcmu
PROVIDER_EXTENSION=2001
PROVIDER_MEDIA_IPV4=192.0.2.30,192.0.2.31
PROVIDER_MEDIA_PROFILE=sdes-aes128-sha1-80
DIAL_ALLOW=2002,2003
```

Use a unique random ATA password (20–128 printable non-space characters). The
ATA needs to answer Digest challenges on both REGISTER and INVITE. Keep its
registration refresh within the 60-second lease. `DIAL_ALLOW` is a comma-separated
list of up to eight exact numeric numbers. `PROVIDER_MEDIA_IPV4` lists up to four
IPv4 addresses, outside the ATA subnet. Both peers must use the negotiated RTP
source address/port and 20-ms G.711 framing.

Run as the configured non-root service account. Provision a dedicated owner-0700
state directory on persistent storage:

```sh
vgw --check-config --config "$VGW_CONFIG" --call-config "$CALL_CONFIG" --state-dir "$CALL_STATE"
vgw --serve --config "$VGW_CONFIG" --call-config "$CALL_CONFIG" --state-dir "$CALL_STATE"
```

`--check-config` checks the protected configuration and TLS policy syntax offline.
At startup the serving process also validates the ATA and provider interface
bindings. `VGW_REGISTER_ACCEPTED` and `VGW_REGISTER_REFRESHED` describe provider
registration; they are not proof that the provider or ATA can carry a call.

## Operating limits and bench checks

- One call at a time, with up to 25 seconds for setup and a two-minute total
  budget. VGW journals ownership before sending the opposite INVITE. A call
  with unconfirmed hangup leaves a durable unresolved entry. Reconcile both
  dialogs with the operator before rotating or recovering the journal. The
  bounded `direct-calls.journal` also needs offline rotation when full; keep
  its records free of SIP messages, numbers, credentials and audio.
- The provider must offer one `RTP/SAVP` PCMA stream and a single inline
  `AES_CM_128_HMAC_SHA1_80` key, delivered over verified SIP/TLS. Plain RTP,
  early media, alternative media destinations, transfers, hold/renegotiation,
  RTP telephone events and RTCP are outside this profile. RTP is terminated
  independently on both legs; the adjacent RTCP socket is reserved and never
  parsed or forwarded.
- Before using a real account, verify registration and renewal on the same
  provider TLS flow, inbound ringing and outbound authorization, two-way
  audio, hangup from each leg, canceled setup, and persistent blocking after
  a hangup without confirmation. First use the synthetic fixture in
  `internal/phone`; record physical ATA model, firmware, codec and provider
  profile separately. Real-provider SDES-SRTP compatibility remains unverified.

```sh
go test -race -count=1 -timeout=120s ./internal/phone ./internal/serviceconfig ./cmd/vgw
```
