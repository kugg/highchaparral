# VGW threat model

VGW protects local telephony equipment by terminating provider SIP and RTP. Its security depends on which process accepts a call, where audio may go and who can spend money on the provider account.

## Choose the right deployment

| Mode | Who talks to whom | What is authorized |
| --- | --- | --- |
| Provider registration, `vgw --serve` | VGW registers with the configured provider over TLS. | Maintain an upstream registration only. No local ATA registrar or call route. |
| Account test, `vgw --serve-byok` | Browser → Asterisk over SIP/WSS. A separate HTTPS handler requests a reservation over a Unix socket. VGW matches the Asterisk ARI event and creates a provider leg. | One matching test call. Asterisk handles WebRTC and its own internal calls. VGW cannot enforce policy on calls that stay inside the PBX. |
| Direct ATA experiment, [PR #133](https://github.com/kugg/highchaparral/pull/133), `cmd/direct` | One fixed ATA → VGW over UDP on an isolated voice LAN. | Register and call extension 8 for local PCMA echo. No Asterisk, provider credentials or external route. Physical compatibility remains unverified. |
| Direct provider calling, proposed | ATA ↔ VGW ↔ provider, with independent SIP dialogs and RTP sessions. | Disabled until the call controls below exist. Inbound and outbound routing require separate decisions. |

The [Compose example](vgw/deploy/docker/compose.yaml) starts the account test. It shares Asterisk's network namespace and publishes no ports by default. Review every override. A diagram of the proposed direct path does not describe this deployment.

## Assets and trust boundaries

Protect provider credentials and credit, local credentials, registration bindings, call destinations, audio, call metadata and the availability of the phone. Treat the ATA as a device worth protecting **and** a potentially compromised client.

- **Provider edge.** Assume callers can supply arbitrary signaling and audio. Even an authenticated provider can send unsafe SDP. TLS authenticates the configured SIP peer. It does not authenticate caller ID or encrypt ordinary RTP.
- **Voice LAN.** Assume a nearby host may observe, replay or spoof UDP. Restrict SIP and media to the intended peers with network controls. A private IP alone proves no identity. Keep ATA provisioning and management off the provider-facing network. [ATA-tools](https://github.com/kugg/ATA-tools) covers device setup.
- **Browser and PBX.** Treat browser input and ARI events as untrusted. The operator controls the HTTPS handler, PBX configuration, peer certificates and socket permissions. A compromised PBX can observe local audio and influence events. Loopback is shared within the network namespace.
- **Host.** Trust the operator, host kernel, installed binaries and protected configuration. Run with least privilege. Host compromise can expose live secrets and audio. VGW offers no protection against a hostile host administrator.

## What changes without Asterisk

In the browser path, Asterisk handles local signaling and WebRTC. VGW checks the ARI peer, event and one-use reservation before creating a provider call. Removing Asterisk removes that source of call identity and that admission path. The direct listener takes responsibility for parsing local SIP, maintaining bindings, admitting dialogs and controlling media destinations.

### Direct listener policy in PR #133

VGW applies one policy to every peer. It does not detect the hardware model. REGISTER requires a separate local password and Digest MD5 with qop auth. VGW issues single-use challenges and limits leases to 60 seconds. Use a unique random password because captured exchanges allow offline guessing.

For echo calls VGW checks the lease, source IP and port, and From user. INVITE has no independent challenge. A spoofed or compromised endpoint could occupy the echo slot. **These checks do not authorize a billable call.** PR #133 accepts PCMA only. [PR #135](https://github.com/kugg/highchaparral/pull/135) adds an explicit PCMU option per listener. Both use a single codec at 20 ms. A device that cannot meet these requirements may fail to register or carry audio.

### Device evidence

Record model, hardware revision, firmware, configuration and peer together. A result applies only to the tested combination.

| Device | Available evidence | What remains unknown |
| --- | --- | --- |
| Cisco ATA 186 | [One isolated bench](https://github.com/kugg/ATA-tools#readme) with SIP 3.1(0) and a specific profile demonstrated registration, ringing and two-way RTP with Asterisk. | Direct VGW Digest, renewal, Contact formatting and PCMA negotiation still need a device test. |
| Cisco SPA112 | In scope for a separate hardware check. No direct VGW result recorded. | Verify each configured line’s identity, source port, renewal, codec and hangup behavior. Keep the 186 results separate. |
| Linksys PAP2 | [MAME research](https://github.com/kugg/ATA-tools/blob/main/docs/pap2-mame-reproduction.md) records an emulator trace from an image marked BAD_DUMP. | No physical device is available. Use synthetic cases or sanitized prior observations. Direct SIP behavior remains unverified. Do not apply Cisco firmware or profile procedures. |

For any other model or firmware, start with unknown compatibility. Never grant weaker authentication or broader media access based on a User-Agent string. Scope any necessary exception to explicit operator configuration and test that other peers remain restricted.

### What test fixtures prove

- The direct Go tests construct synthetic REGISTER, Digest and SDP inputs. Passing them shows how VGW handles those inputs. They provide no hardware compatibility result.
- `cmd/lab-peer` exercises one synthetic SIP dialog without registration or audio. `cmd/handset-check` relies on an existing authenticated Asterisk endpoint. Neither exercises direct ATA registration.
- Keep shared policy tests separate from device regressions. For each device case, record the model, firmware, peer, sanitized observation and expected outcome. Label simulated, emulated and physical results separately. Test the observed quirk alongside a rejected unsafe variant.

## Required before direct provider calls

These are design requirements. Each row describes a failure the implementation must prevent and a test to add with that feature.

| Threat | Required behavior | Regression check |
| --- | --- | --- |
| Registration hijack or stale binding | Bind one authorized identity to the allowed endpoint. Expire or remove it atomically. Keep local and provider credentials separate. | Reject replay, changed Contact and wrong credentials. Confirm refresh and removal. |
| Unauthorized outbound calls | Authenticate each new call independently of registration. Bind authorization to the endpoint and destination. Apply an explicit dial policy and call limits. | A spoofed INVITE with a valid lease, changed target or repeated request creates no additional provider call. |
| Unwanted inbound calls or transfers | Accept only authorized provider dialogs for a configured active local binding. Generate local signaling from approved fields. | Unknown accounts, forged caller identity and unsolicited redirects cannot select a new route. |
| Media redirection or injection | Validate each leg separately. Use the approved provider media policy externally and the bound ATA internally. Rebuild RTP from validated audio frames. Keep media anchored at VGW. | Reject unexpected RTP sources, unsupported codecs and cross-leg SDP destinations. Verify two-way audio and independent RTP state. |
| Stuck calls, duplicate charges or resource exhaustion | Bound attempts, duration, concurrent calls and cleanup. Stop media on teardown. Block redial while provider settlement is uncertain. | Exercise both hangup directions, timeout, lost replies and restart. Confirm no automatic duplicate call. |
| Secret or audio disclosure | Keep credentials, authorization headers, raw SIP and audio out of logs, diagnostics and CI artifacts. | Use synthetic secrets and inspect failure output for disclosure. |

## Keep the model current

When a PR changes a listener, peer, credential, call route, media path or deployment default, answer these questions in the PR and update the affected row.

1. Which mode changes, and what can a peer do now?
2. Which component enforced the old restriction, and where is it enforced now?
3. What must the operator change, and what happens if configuration is missing?
4. Which positive and negative tests cover the change? Which assumptions still need a real device?

[Component contracts](vgw/claims.json) describe specific controls and their tests. ARI and BYOK results apply only to paths that execute those controls. Update relevant contracts and tests when responsibility moves. Record hardware observations separately from simulated results.
