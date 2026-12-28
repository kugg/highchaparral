# High Chaparral

VGW is a Go gateway that lets you use a SIP provider without exposing Asterisk or your analog telephone adapter (ATA) directly to provider traffic. It terminates SIP signaling and RTP media, validates calls and exchanges audio with Asterisk over a separate RTP stream.

```text
SIP provider <-> VGW <-> Asterisk <-> ATA <-> analog phone
```

The project is in early development. See the [threat model](security.md) for deployment assumptions and call permissions.

## Install

Download a [release](https://github.com/kugg/highchaparral/releases) for Debian or OpenWrt (Linux/amd64), and follow the [installation guide](vgw/packaging/README.md).

Alternatively, [deploy with Docker Compose](vgw/deploy/docker/README.md) or [build VGW from source](vgw/README.md#install).

## Getting started

Run `vgw` for a network-free dry run. Follow the [VGW quick start](vgw/README.md#getting-started) to register a provider account. Registration runs independently of Asterisk.

The optional [WebRTC softphone](vgw/softphone/README.md) uses Asterisk for BYOK account test calls. For Cisco ATA 186/188 setup, see [ATA-tools](https://github.com/kugg/ATA-tools/blob/main/docs/getting-started.md).

[MIT license](vgw/LICENSE)
