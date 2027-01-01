# Register an ATA directly with VGW

These settings describe the VGW listener. Check your model and firmware before configuring the phone. The Go tests use synthetic requests and make no device compatibility claim.

Use an isolated voice LAN. Create a private file outside the repository (mode 0600) with two lines, a numeric local extension and a unique random password of 16–128 printable ASCII characters without spaces. Keep provider credentials separate.

From the VGW module, supply the VGW and ATA UDP addresses in that order.

```sh
go run ./cmd/direct 192.168.1.1:5060 192.168.1.2:5060 < "$HOME/.vgw-ata"
```

Set the ATA registrar and proxy to the VGW address. Set the user and authentication ID to the extension, enter the local password and enable registration. Use a 60-second expiry. The realm is `vgw`.

After registration, dial 8 for a 30-second echo check. On a handset that uses `#` to send the digits, dial `8#`. The local [handset offer profile](../../docs/persistent-calling.md#handset-offers) selects the configured G.711 codec (PCMA by default) at 20 ms, with an even RTP port above 1023. Provider calls are disabled.

For a phone configured for G.711 μ-law, use the same command with `pcmu` after the ATA address. Select the codec by line configuration. Each listener serves one fixed peer. This setting affects local echo only.

SIP replies and hangup use the configured ATA address and port. The ATA must send RTP from the address and port in its offer and use the next port for RTCP. Echo does not learn replacement endpoints during the call. When testing a phone, check registration and renewal, echo audio, and hangup both from the phone and after the gateway's timeout.

## Device coverage

| Target | Test plan |
| --- | --- |
| Cisco ATA 186 | Verify registration, renewal, echo and hangup with the installed firmware. Record any differences from the Asterisk bench. |
| Cisco SPA112 | Run the same checks independently. Record the line number, SIP source port and codec configuration. |
| Linksys PAP2 | Use synthetic protocol cases and sanitized historical observations when available. Hardware is unavailable. |

The ATA186 sent extension `8` with four payloads in one stream. Its exact encoding strings were not retained. The test vectors model plausible mono descriptors; check audio and hangup on the actual firmware. Never select authentication rules from a device name.

The listener requires Digest MD5 with qop auth for REGISTER. INVITE relies on the registered source address, port and extension. It has no separate challenge. Restrict network access to the ATA. Physical firmware compatibility is unverified.

[ATA lifecycle notes](https://github.com/kugg/ATA-tools/blob/main/docs/ata-lifecycle-atlas.md) cover refresh, removal and Min-Expires. The [bench proxy](https://github.com/kugg/ATA-tools/blob/main/telephony/sip_bench_proxy.py) uses a 60-second lease.
