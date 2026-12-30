# Persistent provider calling

`vgw --serve --call-config …` runs a provider registration and a single direct ATA
line in one process. A provider INVITE for the configured extension on the
registered TLS connection rings the ATA. Dialing an allowlisted number on that
ATA starts an outbound provider dialog after fresh SIP Digest authentication.
The ATA can use PCMA or PCMU. The provider leg uses PCMA over SDES-SRTP. VGW
decodes 20-ms G.711 frames to PCM and independently re-encodes and packetizes
them on the receiving leg, including calls with the same codec on both sides.

## Provision the line

Start unattended commissioning with calls disabled. Use `--registration-only`
and set both `DIAL_ALLOW=none` and `PROVIDER_MEDIA_IPV4=none`. Either setting
without the other, or a mismatch with the launch mode, fails configuration
validation. The protected line file still specifies its provider media policy.
For a dedicated office profile add `--office-account`: `--config` then points
to the four-field provider profile (no ARI credentials needed). The configured
extension must match. VGW verifies the provider TLS name separately from the
network registrar. Supply a private runtime directory owned by the service
user (0700), separate from its private durable state directory.

```sh
vgw --serve --registration-only --office-account --config "$OFFICE_PROFILE" \
  --call-config "$CALL_CONFIG" --state-dir "$CALL_STATE" --runtime-dir "$CALL_RUN" --debug
```

VGW checks for other bindings with a Digest-authenticated, zero-expiry request
for a fresh Contact. An existing binding stops activation. The client refreshes
its own Contact on the same connection at half the grant or 20 seconds,
whichever comes first. If `registration.active` remains after exit, reconcile
the account before restarting. Never remove a foreign binding.

### Recovery while the service is running

If the provider closes TLS or stops answering beyond the same-flow retry
budget, VGW clears provider readiness and keeps the ATA registrar running.
It closes the failed flow, resolves the registrar again and opens a new TLS
connection with the configured trust policy. Transient failures back off
from 2 seconds to 1 minute without an attempt limit. A longer valid SIP
`Retry-After` takes precedence. Recovery also runs in registration-only mode;
calls remain disabled in that mode.

Each connection uses a new Contact, Call-ID and authentication exchange.
VGW keeps the original durable reservation while it waits for an authenticated
empty contact list. If the previous Contact is still listed, it waits for
expiry and checks again. A foreign or ambiguous binding, failed trust check,
permanent rejection or unsettled call stops recovery. A call never moves to
the replacement connection. Shutdown during an unresolved outage preserves
`registration.active` for operator reconciliation.

Look for `provider_reconnecting`, optionally `previous_contact_pending`,
then `provider_recovered` in debug output. The provider confirmation count
resets on a lost flow. Check for a fresh grant and subsequent renewal on the
same PID. For a call-enabled line, verify that an external call rings, is
answered, carries speech both ways for 30 seconds, hangs up and is followed
by another successful refresh. Ringing alone is insufficient.

### Reading status

`line-status.json` in the runtime directory contains the process PID, update
time, mode, and separate `provider` and `ata` confirmation counts and expiry
times (Unix seconds). Check the running PID, a fresh update, and **both**
unexpired leases. Wait for each count to increase to prove renewal. A historical
startup message cannot establish current connectivity. `--debug` writes rate-
limited UTC categories, SIP codes and durations to stderr. Check `tls_verified`,
`provider_challenge`, `provider_query_clear`, `provider_authenticated` and
`ata_authenticated` in order on their respective legs. `provider_binding_invalid`
means the answer did not identify one valid owned binding. `unregister_unconfirmed`
requires reconciliation. Packet traces, addresses and identities are excluded.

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

### Handset offers

For an initial INVITE from the registered handset, both persistent calling and
local echo select **only the configured codec**. The offer must include its
static payload type (0 for PCMU or 8 for PCMA) in one `RTP/AVP` audio stream
at the fixed handset address. The order of the payloads does not set policy.
For example, `m=audio 20000 RTP/AVP 8 0 4 101` can be answered with PCMU when
the line is configured for PCMU, even though PCMA is first.

The handset may also list the other G.711 law, G.723 (4) and one dynamic
telephone-event payload (96–127). Static mappings are optional. Any supplied
`rtpmap` must match the payload and 8 kHz mono encoding, e.g. `PCMU/8000` or
`PCMU/8000/1`. A dynamic payload requires `telephone-event/8000`; its optional
`fmtp` list may be `0-15` or `0-16`. Alternatives are validated and discarded.
G.723 audio and RTP telephone events are never negotiated or relayed. Duplicate
payloads, conflicting mappings, extra streams and non-20-ms packet times are
rejected. Without a packet-time attribute the same 160-sample frame check
still applies. VGW sends a single codec and requires a single codec in replies.

On a physical retest, record only the payload classes, whether voice mappings
used an explicit mono channel, rate and packet-time agreement, response code,
audio in each direction and hangup. Do not retain SIP, SDP or audio samples.

### Start the calling service

Run as the configured non-root service account. Provision a dedicated owner-0700
state directory on persistent storage:

```sh
vgw --check-config --config "$VGW_CONFIG" --call-config "$CALL_CONFIG" --state-dir "$CALL_STATE"
vgw --serve --config "$VGW_CONFIG" --call-config "$CALL_CONFIG" --state-dir "$CALL_STATE" --runtime-dir "$CALL_RUN"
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

For a quick handset change, run the offer, echo, two-way audio and teardown
cases from `vgw/`. They use independent loopback sockets and synthetic accounts.

```sh
go test -race -count=1 -run '^Test(HandsetOffer(Scope)?|EchoHandsetOffer|PersistentCallsBothDirections)$' ./internal/direct ./internal/phone
```

Run the complete package tests before a deployment:

```sh
go test -race -count=1 -timeout=120s ./internal/direct ./internal/phone ./internal/serviceconfig ./cmd/vgw
```
