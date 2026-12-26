# Register an ATA directly with VGW

These settings describe the VGW listener. Check your model and firmware before configuring the phone. The Go tests use synthetic requests and make no device compatibility claim.

Use an isolated voice LAN. Create a private file outside the repository (mode 0600) with two lines, a numeric local extension and a unique random password of 16–128 printable ASCII characters without spaces. Keep provider credentials separate.

From the VGW module, supply the VGW and ATA UDP addresses in that order.

```sh
go run ./cmd/direct 192.168.1.1:5060 192.168.1.2:5060 < "$HOME/.vgw-ata"
```

Set the ATA registrar and proxy to the VGW address. Set the user and authentication ID to the extension, enter the local password and enable registration. Use a 60-second expiry. The realm is `vgw`.

After registration, dial 8 for a 30-second echo check. Offer PCMA only, 20 ms, with an even RTP port above 1023. Provider calls are disabled.

The listener requires Digest MD5 with qop auth for REGISTER. INVITE relies on the registered source address, port and extension. It has no separate challenge. Restrict network access to the ATA. Physical firmware compatibility is unverified.

[ATA lifecycle notes](https://github.com/kugg/ATA-tools/blob/main/docs/ata-lifecycle-atlas.md) cover refresh, removal and Min-Expires. The [bench proxy](https://github.com/kugg/ATA-tools/blob/main/telephony/sip_bench_proxy.py) uses a 60-second lease.
