# Noll SPA112 → Eventphone 0310 one-use candidate

This command is a diagnostic **candidate**, not a persistent office gateway
or a production deployment instruction. It can dial only the fixed Noll
`PJSIP/112` AOR and Eventphone's automated Network Announcement `0310`.
It does not accept a SIP URI, a number, a caller header or an SDP/media
address as a target. It does not enable inbound Eventphone calls, a browser
route or a new host listener. The provider leg offers plaintext PCMA RTP;
this candidate does not solve JER-15 authenticated provider media.

The operator-owned, nonroot private config uses the existing eight-key
`serviceconfig.Config` format, with explicit `UPSTREAM_CERT_SHA256=ca-only`,
`hg.eventphone.de:5061`, the development account, ARI credentials, an
owned `SIP_BIND_IPV4`, and `ARI_BASE_URL=https://127.0.0.1:8089`.
The provisioned public ARI leaf is `ari-peer.pem` next to that config.
None of these private values belongs in source, image labels, argv, logs
or the public artifact. The dedicated 0700 state directory holds only
one owner-0600 approval key and a fresh `attempt-<id>.json` stage.

Default invocation is inert. An explicit `--stage --attempt-id <fresh-id>`
validates private config, the local bind and trust inputs, creates a key
and reserves exactly the fixed 0310 target **without a call**. A separate
explicit `--run --attempt-id <same-id>` consumes the fsynced stage before
the first SPA dial. A failed or ambiguous run remains spent; a new ID in
the same directory is refused. It never redials automatically. Output is
a fixed category; `result.json` retains only category and bounded local
RTP packet counts, never audio, SIP/SDP, target or credentials.

The call coordinator subscribes to pinned loopback ARI, creates an owned
bridge and ExternalMedia socket, dials `PJSIP/112` once, and waits for
the handset channel to reach Up before the provider REGISTER/INVITE.
It relays only 160-byte PCMA payloads with independently generated RTP
headers, checks the negotiated provider media source and codec, and
requires at least 20 real ExternalMedia packets in **each** direction.
Successful provider BYE/Unregister and owned ARI cleanup are required.
The 75-second bound and source counters cannot prove intelligible speech;
an attended handset observation remains a separate physical gate.

No Noll image, credential stage, runtime controller or live call is
provided by this source change. Before deployment, pin a clean commit,
build/test the same linux/amd64 candidate, independently review the
private stage and the approved `container:noll-combined-v14` backend,
verify real socket scope and exact rollback, and repeat post-apply
v14/DHCP/SPA registration/Immich checks. The old inert Noll artifact
is not this executable. Do not copy its `--serve` REGISTER-only binary
as a call service or reuse any consumed provider target stage.
