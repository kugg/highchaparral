# VGW — VoIP Gateway

VGW is a Go service for SIP registration and voice calls. It terminates and validates external SIP signaling and RTP media, translates accepted calls into local Asterisk REST Interface (ARI) operations and exchanges audio through a separate RTP stream. This isolates Asterisk and the connected analog telephone adapter (ATA) from direct provider traffic.

The project is in early development.

## Install

Download a [release](https://github.com/kugg/highchaparral/releases) for Debian or OpenWrt (Linux/amd64). Follow the [package verification and installation guide](packaging/README.md). Packages install `/usr/bin/vgw`.

For a paired VGW and Asterisk container deployment, see the [Docker Compose guide](deploy/docker/README.md).

To build from source on Linux, use the Go version in [packaging/go-version](packaging/go-version):

```sh
git clone https://github.com/kugg/highchaparral.git
cd highchaparral/vgw
CGO_ENABLED=0 go build -trimpath -o vgw ./cmd/vgw
./vgw
```

Running VGW without arguments performs a network-free dry run.

## Getting started

Run VGW as a dedicated non-root user. Follow the [runtime guide](docs/configurable-daemon-runtime.md) for private file permissions and paths.

### Register with a SIP provider

Fill in the [configuration template](deploy/ansible/templates/voip-gateway.config.j2) at `/etc/voip-gateway/config`. Registration needs no Asterisk instance.

```sh
vgw --check-config
vgw --serve
```

This command maintains registration. To enable incoming and outgoing calls with a fixed ATA, add the protected call-line profile described in the [persistent calling guide](docs/persistent-calling.md).

### Test an account with the WebRTC softphone

Configure [authenticated local ARI](docs/ari-peer-provisioning.md) on Asterisk. Configure `/etc/voip-gateway/byok.config` with ARI credentials, provider host/port/TLS identity, explicit `UPSTREAM_CERT_SHA256=ca-only` and the two authorized HTTPS site origins (`SITE_ORIGIN_LAN`, `SITE_ORIGIN_WG`). Provision `ari-peer.pem` alongside the config. Start the BYOK test fixture.

```sh
vgw --serve-byok
```

For browser calls, follow the [softphone setup](softphone/README.md) to connect the HTTPS reservation handler and Asterisk.

Use `./vgw` instead of `vgw` for a local build. Use `--config /absolute/private/path` to select an alternate configuration.

Run the local tests from `vgw/` with `go test ./...`.

[MIT license](LICENSE)
