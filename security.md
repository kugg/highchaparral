# VGW threat model

VGW protects local telephony equipment by terminating provider SIP and RTP. Its security depends on which process accepts a call, where audio may go and who can spend money on the provider account.

## Choose the right deployment

| Mode | Who talks to whom | What is authorized |
| --- | --- | --- |
| Provider registration, `vgw --serve` | VGW registers with the configured provider over TLS. | Maintain an upstream registration only. No local ATA registrar or call route. |
| Account test, `vgw --serve-byok` | Browser → Asterisk over SIP/WSS. A separate HTTPS handler requests a reservation over a Unix socket. VGW matches the Asterisk ARI event and creates a provider leg. | One matching test call. Asterisk handles WebRTC and its own internal calls. VGW cannot enforce policy on calls that stay inside the PBX. |
| Direct ATA experiment, `cmd/direct` | One fixed ATA → VGW over UDP on an isolated voice LAN. | Register and call extension 8 for local G.711 echo. No provider credentials or external route. |
| Line registration, `--serve --call-config … --registration-only` | One local Digest registration and one dedicated provider binding over verified TLS. | Validate authentication and renewals. Both incoming and outgoing calls are refused. |
| Direct provider calling, `--serve --call-config …` | ATA ↔ VGW ↔ provider, with independent SIP dialogs and media sessions. | Requires an explicit dial allowlist and approved provider media endpoints. Enable only after the release checks below. |

The [Compose example](vgw/deploy/docker/compose.yaml) starts the account test. It shares Asterisk's network namespace and publishes no ports by default. Review every override. A diagram of the proposed direct path does not describe this deployment.

## Assets and trust boundaries

Protect provider credentials and credit, local credentials, registration bindings, call destinations, audio, call metadata and the availability of the phone. Treat the ATA as a device worth protecting **and** a potentially compromised client.

- **Provider edge.** Assume callers can supply arbitrary signaling and audio. Even an authenticated provider can send unsafe SDP. TLS authenticates the configured SIP peer. It does not authenticate caller ID or encrypt ordinary RTP.
- **Voice LAN.** Assume a nearby host may observe, replay or spoof UDP. Restrict SIP and media to the intended peers with network controls. A private IP alone proves no identity. Keep ATA provisioning and management off the provider-facing network. [ATA-tools](https://github.com/kugg/ATA-tools) covers device setup.
- **Browser and PBX.** Treat browser input and ARI events as untrusted. The operator controls the HTTPS handler, PBX configuration, peer certificates and socket permissions. A compromised PBX can observe local audio and influence events. Loopback is shared within the network namespace.
- **Host.** Trust the operator, host kernel, installed binaries and protected configuration. Run with least privilege. Host compromise can expose live secrets and audio. VGW offers no protection against a hostile host administrator.

## What changes without Asterisk

In the browser path, Asterisk handles local signaling and WebRTC. VGW checks the ARI peer, event and one-use reservation before creating a provider call. Removing Asterisk removes that source of call identity and that admission path. The direct listener takes responsibility for parsing local SIP, maintaining bindings, admitting dialogs and controlling media destinations.

Provider SIP and SDP end at VGW in the account test. VGW issues ARI actions on the owned Asterisk channel. The media adapters exchange a local call ID and [fixed-size PCMA frames](vgw/internal/calls/calls.go); the [ARI relay](vgw/internal/asterisk/media.go) builds fresh RTP packets. This replaces packet headers but keeps the encoded audio payload. The [provider answer check](vgw/internal/provider/answer.go) precedes library media setup. An unsuitable successful answer still requires ACK and confirmed teardown on the verified signaling flow. This legacy test uses plaintext RTP; it is not the authenticated direct-provider profile.

### Direct listener policy in PR #133

VGW applies one policy to every peer. It does not detect the hardware model. REGISTER requires a separate local password and Digest MD5 with qop auth. VGW issues single-use challenges and limits leases to 60 seconds. Use a unique random password because captured exchanges allow offline guessing.

For echo calls VGW checks the lease, source IP and port, and From user. INVITE has no independent challenge. A spoofed or compromised endpoint could occupy the echo slot. **These checks do not authorize a billable call.**

Only initial handset offers may include [bounded alternatives](vgw/docs/persistent-calling.md#handset-offers). The echo and persistent listeners validate all mappings against their payload types and select the configured G.711 law at 20 ms. An alternative cannot change the RTP peer or enable another codec. Provider SDP and answers to VGW offers still require one format.

The echo listener filters in-dialog messages before library dispatch, rejects renegotiation and unexpected SDP in ACK, and confines SIP, RTP and RTCP to their approved peer endpoints. Invalid requests must leave the listener available for the next valid call.

### Persistent registration

The TLS verification name also identifies the office SIP domain; the configured network registrar can use a different name. Check for an existing binding before adding a Contact. Require a successful Digest transaction and a single owned Contact with positive, bounded expiry on the same connection. Never extend readiness merely because a refresh was sent. Mark ambiguous cleanup for reconciliation. A local registration is a separate, short-lived lease. Both leases must be current before call admission. Redacted debug events may report status codes, grants, retries and lifecycle outcomes, never raw headers or SDP.

### Device evidence

Record model, hardware revision, firmware, configuration and peer together. A result applies only to the tested combination.

| Device | Available evidence | What remains unknown |
| --- | --- | --- |
| Cisco ATA 186 | SIP 3.1(0) registered with a pre-release direct listener on an isolated bench and renewed the 60-second grant after 52 seconds. | Full persistent-service interoperability, SDP, audio and teardown with a real provider need separate checks. |
| Cisco SPA112 | In scope for a separate hardware check. No direct VGW result recorded. | Verify each configured line’s identity, source port, renewal, codec and hangup behavior. Keep the 186 results separate. |
| Linksys PAP2 | [MAME research](https://github.com/kugg/ATA-tools/blob/main/docs/pap2-mame-reproduction.md) records an emulator trace from an image marked BAD_DUMP. | No physical device is available. Use synthetic cases or sanitized prior observations. Direct SIP behavior remains unverified. Do not apply Cisco firmware or profile procedures. |

For any other model or firmware, start with unknown compatibility. Never grant weaker authentication or broader media access based on a User-Agent string. Scope any necessary exception to explicit operator configuration and test that other peers remain restricted.

### What test fixtures prove

- The direct Go tests exercise registration, the running listener, dialog changes, peer-bound sockets and teardown. Persistent-line fixtures use a synthetic TLS provider and UDP ATA. Neither substitutes for checking an actual account and handset.
- `cmd/lab-peer` exercises one synthetic SIP dialog without registration or audio. `cmd/handset-check` relies on an existing authenticated Asterisk endpoint. Neither exercises direct ATA registration.
- Keep shared policy tests separate from device regressions. For each device case, record the model, firmware, peer, sanitized observation and expected outcome. Label simulated, emulated and physical results separately. Test the observed quirk alongside a rejected unsafe variant.

## Required before direct provider calls

### SIP and media termination

VGW must terminate two independent SIP dialogs and anchor two independent media sessions. The only cross-leg data is authorized, typed call events and fixed-size blocks of decoded PCM samples tagged with a VGW-owned call ID.

- **SIP:** Validate the sending peer, dialog and allowed state transition. Generate requests, replies and SDP for the other leg from local configuration and approved call events. Keep SIP credentials, dialog identifiers, routing headers, Contact and raw message bodies local to their own leg. Pin signaling destinations through teardown, including library-generated traffic.
- **SDP:** Enforce one bounded offer/answer policy per leg before applying remote parameters or enabling RTP/RTCP. Check content type, size, structure, stream count, direction, codec, sample rate, packet duration and approved RTP/RTCP endpoints. Require the SIP library to use the validated parameters. Reject unsupported or ambiguous input before it can change an active session. Reject renegotiation and late offers until there is an explicit policy for them.
- **RTP and RTCP:** Check the source and active call, bound packet size and rate, and validate the negotiated RTP format and timing or RTCP report structure on its own leg. Decode accepted audio into fixed-size PCM blocks and pass them through bounded queues. Re-encode for the destination leg even when the codec is the same. Generate that leg's own RTP sequence numbers, timestamps and SSRC, and its own RTCP reports if enabled. Incoming packets, encoded payloads and control metadata never cross the boundary. Audio samples remain untrusted.
- **Network and media protection:** Enforce ingress and egress for both legs. Use explicit provider media endpoint policy and a bound ATA endpoint. Keep a legacy plaintext ATA confined to a verified voice LAN. Specify the provider's required authenticated media profile and fail closed if it cannot be negotiated. SIP/TLS protects the signaling leg; it does not protect plain RTP.

### Release checks

These are design requirements. Verify them against the running gateway with two synthetic peers, including observable egress on both legs. Check that permitted calls still complete and rejected input cannot change the approved route or media state, create an opposite-leg call, or send traffic to an unapproved endpoint.

| Threat | Required behavior | Regression check |
| --- | --- | --- |
| Registration hijack or stale binding | Bind one authorized identity to the allowed endpoint. Expire or remove it atomically. Keep local and provider credentials separate. | Reject replay, changed Contact and wrong credentials. Confirm refresh and removal. |
| Unauthorized outbound calls | Authenticate each new call independently of registration. Bind authorization to the endpoint and destination. Apply an explicit dial policy and call limits. | A spoofed INVITE with a valid lease, changed target or repeated request creates no additional provider call. |
| Unwanted inbound calls or transfers | Accept only authorized provider dialogs for a configured active local binding. Generate local signaling from approved fields. | Unknown accounts, forged caller identity and unsolicited redirects cannot select a new route. |
| Untrusted SIP or SDP changing a call | Apply the per-leg policy from setup through teardown, before the library commits a state or destination change. | Verify valid setup and hangup. Exercise rejected SDP, unsupported in-dialog changes and unexpected routing information. Confirm no change to the authorized dialog or remote media endpoints. |
| Media redirection or injection | Admit only the active leg's approved RTP/RTCP. Decode and re-encode bounded audio and generate independent packet state. | Verify that two-way audio goes through the decoder and encoder even for a same-codec call. Check independent headers and timing on the wire. Reject out-of-policy sources, formats, packet sizes, rates and stale-call frames; confirm that no rejected packet is bridged. |
| Stuck calls, duplicate charges or resource exhaustion | Bound attempts, duration, concurrent calls and cleanup. Stop media on teardown. Block redial while provider settlement is uncertain. | Exercise both hangup directions, timeout, lost replies and restart. Confirm no automatic duplicate call. |
| Secret or audio disclosure | Keep credentials, authorization headers, raw SIP and audio out of logs, diagnostics and CI artifacts. | Use synthetic secrets and inspect failure output for disclosure. |

## Keep the model current

When a PR changes a listener, peer, credential, call route, media path or deployment default, answer these questions in the PR and update the affected row.

1. Which mode changes, and what can a peer do now?
2. Which component enforced the old restriction, and where is it enforced now?
3. What must the operator change, and what happens if configuration is missing?
4. Which positive and negative tests cover the change? Which assumptions still need a real device?

[Component contracts](vgw/claims.json) describe specific controls and their tests. ARI and BYOK results apply only to paths that execute those controls. Update relevant contracts and tests when responsibility moves. Record hardware observations separately from simulated results.
