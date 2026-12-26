# Docker Compose deployment

Build and run VGW and Asterisk together on a Linux/amd64 Docker Engine host
with the Compose v2 plugin. VGW runs `--serve-byok`; Asterisk is built using
the same [pinned recipe](../../packaging/README.md#asterisk-source-build-and-repin)
as the native-package tests. The VGW image contains the service binary, not
lab binaries. Its Go toolchain must match `packaging/go-version`; for an
immutable builder selection, pass a reviewed `GO_IMAGE` tag plus digest to
`docker compose build --build-arg GO_IMAGE=... vgw`.

The two containers share Asterisk's network namespace to preserve VGW's
authenticated loopback-only ARI and local RTP boundary. They use distinct
non-root identities and separate mounts. No ports are published by default.

## Configure

Keep site configuration, credentials, TLS keys and state outside the checkout.

1. Copy `compose.env.example` to a private external file (for example,
   `/srv/vgw/docker.env`). Choose distinct non-root numeric UID/GID pairs and
   absolute directories accessible to the Docker daemon. Create all five
   configured directories before starting. The respective service UID/GID
   must own its config, runtime and state directories with mode `0700`.
2. Copy the `config/asterisk/*.conf` files into `ASTERISK_CONFIG_DIR`. Create
   `ari.conf` from `ari.conf.example` with a unique random ARI password.
   Provision the Asterisk TLS leaf with IP SAN `127.0.0.1` as `ari.crt` and its
   matching private key as `ari.key`; both are owner-only. For example, generate
   a dedicated local ARI certificate with `openssl req -x509 -newkey ec
   -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj '/CN=VGW ARI'
   -addext 'subjectAltName=IP:127.0.0.1' -keyout ari.key -out ari.crt` in that
   protected directory. The supplied HTTP config binds ARI to loopback only.
3. Copy `config/byok.config.example` into `VGW_CONFIG_DIR` as `byok.config`
   and replace the example values with your provider, ARI credentials and
   authorized HTTPS origins. Copy only Asterisk's **public** `ari.crt` to
   `VGW_CONFIG_DIR/ari-peer.pem` via the trusted provisioning channel. Do not
   copy its private key. Set the private config and peer files to the VGW
   owner/group and mode `0600`; apply `0600` to Asterisk config/key files as well.
   See [ARI provisioning](../../docs/ari-peer-provisioning.md) for trust and rotation.
4. Configure your authenticated ATA/PJSIP or WebRTC endpoints in Asterisk.
   The supplied dialplan has a local ATA echo extension (`600`, context
   `from-ata`) and the bounded browser Stasis route (`from-webrtc`). It does
   not create SIP accounts, a provider-to-ATA dialplan or a web/CGI server.
   For BYOK calls, connect your [softphone and same-origin HTTPS reservation
   handler](../../softphone/README.md) to the protected `byok.sock` in
   `VGW_RUNTIME_DIR`. The socket is owner-only; run the handler under the
   appropriate identity. Keep ARI private; if serving browser SIP/WSS via a
   proxy, expose only the authorized SIP WebSocket path, never ARI.

For a trusted LAN ATA, add an external Compose override with only the SIP
and RTP mappings required by your configured PJSIP transport, bound to the
actual LAN IP. For example (replace the address and match the actual RTP range):

```yaml
services:
  asterisk:
    ports:
      - "192.0.2.10:5060:5060/udp"
      - "192.0.2.10:20000-20100:20000-20100/udp"
```

The address above is documentation-only. Use an owned address, authenticated
endpoints, appropriate firewall policy and matching SIP/RTP NAT advertisement.
Do not publish 8088/8089. Provider SIP/RTP reachability depends on your site's
network/NAT configuration; the Compose smoke test does not validate it.

## Run

From `vgw/deploy/docker/` (add `-f /private/site.override.yaml` after
`-f compose.yaml` if using a site override):

```sh
docker compose --env-file /srv/vgw/docker.env config --quiet
docker compose --env-file /srv/vgw/docker.env up --build -d --wait
docker compose --env-file /srv/vgw/docker.env ps
docker compose --env-file /srv/vgw/docker.env down
```

For registration-only operation use a protected `config` file from the
[registration template](../ansible/templates/voip-gateway.config.j2) and
override VGW's command to `["--serve"]` and disable its BYOK socket healthcheck.
Do not run two modes against the same reserved SIP bind port. No service is
automatically restarted after an ambiguous call; retain state and resolve
stale journals/sockets rather than deleting them or replaying calls.

## PR validation

The **VGW Docker Compose** workflow runs `tests/smoke.py` on a disposable
Linux runner on each PR. It validates Compose, builds both images, starts
the actual services on a Docker-internal network with no published ports,
checks non-root identities, authenticated ARI and VGW's Stasis subscription,
originates and hangs up a local Asterisk call, checks BYOK origin admission
and reservation, then checks VGW's clean socket removal. It uses synthetic
credentials generated in private tmpfs and removes its unique Compose project.

The same test can be explicitly run on a **disposable** rootful Docker host:

```sh
sudo python3 -B tests/smoke.py
```

This verifies the container wiring and local call/reservation paths, not a
real provider call, two-way provider audio, endpoint compatibility or the
site HTTPS/CGI integration. Those require separate attended site tests.
