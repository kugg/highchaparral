# One-use handset listening check

`cmd/handset-check` is an opt-in diagnostic for an existing, authenticated
local Asterisk PJSIP endpoint and the provider transport already supported
by VGW. It is built separately from `cmd/vgw` and does not change daemon
flags, dialplans, browser assets, or the Linux/OpenWrt service package.

Beside the existing protected VGW config and `ari-peer.pem`, provision a
`handset-route` file with exactly two lines in this order: `AOR=` followed
by the local numeric PJSIP AOR, and `DESTINATION=` followed by the approved
numeric provider extension. Give it the same ownership and mode as the
private config. It cannot name a SIP URI, a context, a listener, or a media
address. A supervisor can provide an alternate, protected path with
`--route-file`. Use an explicit local source interface address in the
protected config, and run as the existing unprivileged service identity.

Use a dedicated empty, private, persistent `--state-dir` for each approved
attempt. The default mode (`plan`) is inert. `--mode preflight` validates
the same config, trust and local bind without connecting or writing state.
`--mode stage` writes a durable 15-minute approval bound to the endpoints,
account/trust config, timestamp and directory identity. `--mode run`
must win an exclusive, synced spend marker before any ARI or SIP operation.
No code path retries or removes spent state. Preserve the directory if a
process or request fails, including when a result cannot be published.

The handset rings first. The listening window starts at the accepted
provider answer and supports a confirmed earlier peer hangup. Initial
RTP cannot cut it short. The same dialog and TLS trust rules apply to peer
BYE, and a response actually sent on the transaction plus unregister and
local cleanup are required for settlement. A timed-out/missing response
stays unconfirmed. The receipt contains fixed terminal categories and
counts at Asterisk's local bridge, including non-silent frames. Only the
attending listener can confirm that the audio was audible. No audio,
addresses, identifiers, or account details are recorded by this command.
