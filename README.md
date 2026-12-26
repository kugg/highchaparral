# High Chaparral

High Chaparral is a Go-based VoIP gateway (VGW) that sits in front of Asterisk. It handles provider SIP registration and voice calls, translating and validating signaling and media to protect Asterisk and the analog telephone adapter (ATA) behind it.

```text
SIP provider <-> VGW (Go) <-> Asterisk <-> ATA <-> analog phone
```

VGW terminates external SIP and RTP rather than forwarding raw provider traffic to Asterisk. It uses Asterisk's REST Interface (ARI) and a separate RTP stream on the internal side.

The project is in early development. See the [threat model](vgw/security/THREAT_MODEL.md) for deployment assumptions and call permissions.

## Install

Download a [release](https://github.com/kugg/highchaparral/releases) for Debian or OpenWrt (Linux/amd64), and follow the [installation guide](vgw/packaging/README.md).

Alternatively, [deploy with Docker Compose](vgw/deploy/docker/README.md) or [build VGW from source](vgw/README.md#install).

## Getting started

Run `vgw` for a network-free dry run. Follow the [VGW quick start](vgw/README.md#getting-started) to configure Asterisk, register with a SIP provider and make calls.

VGW also includes a [browser softphone](vgw/softphone/README.md).

[MIT license](vgw/LICENSE)
