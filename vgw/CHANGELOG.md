# VGW changelog

## 0.2.1

### Fixes

- IPv4 registrar startup no longer waits for an IPv6 DNS response when an IPv4 address is available.
- Persistent lines (`--serve --call-config`) keep the local handset registrar running during provider outages. VGW resolves the provider again and opens a fresh, verified TLS connection with backoff. It honors `Retry-After` and checks registration ownership before resuming service. Active calls cannot move to the replacement connection.
- OpenWrt package tests retry interrupted downloads and temporary feed errors (HTTP 500, 502, 503 and 504) without passing partial data to the installer. TLS, signature and checksum failures still stop the build.

### Upgrade notes

- The packages install the VGW executable and notices. Keep service configuration and credentials separate. Registration-only mode continues to reject calls.
- Development registration and one-shot provider checks now require an explicit credential file path via `ATA_PROVIDER_TEST_CREDENTIAL_FILE`. Set the path only for the test process. Existing one-use reservations still apply.
- The optional Asterisk source build now uses `--numeric-only-pjsip`, `ASTERISK_TRACK=numeric-only` and `VGW_NUMERIC_ONLY_PJSIP=1`. The deployment checker uses `VGW_` status labels. See the [packaging guide](packaging/README.md).
- Updated Go networking, SRTP and related dependencies. Replaced site-specific examples and build labels with portable defaults.
