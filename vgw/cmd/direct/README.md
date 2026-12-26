# Direct SIP audio check

On an isolated voice LAN, run from the VGW module with the VGW bind address first and the ATA's fixed UDP signaling address second.

```sh
go run ./cmd/direct 192.168.1.1:5060 192.168.1.2:5060
```

Set the phone to direct SIP without registration. Dial extension 8 at the VGW address. Offer only G.711 A-law (PCMA), 20 ms, with an even RTP port above 1023. You should hear your own voice. The read deadline is 30 seconds.

This experimental listener accepts one dialog at a time. Restrict access to the isolated LAN. Source filtering provides no authentication. No provider, Asterisk, account or external calls are involved. ATA firmware compatibility is unverified.
