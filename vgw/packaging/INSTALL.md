# VGW binary packages

These packages install `/usr/bin/vgw` and its notices. Installation does
not create users, write configuration or start a service. The owning
deployment must supply the non-root identity, private configuration, pinned
ARI peer, service definition and persistent state. Site/CGI deployment is
managed separately. `vgw` without arguments is a dry run for a non-root user.

- Debian amd64: `.deb`, dependency `ca-certificates`.
- OpenWrt x86/64 25.12: APK v3, dependency `ca-bundle`.
- OpenWrt x86/64 24.10: `.ipk`, dependency `ca-bundle`.

Verify the GitHub release attestation and checksums before installation.
The OpenWrt APK is signed with the release's `vgw-release.pem` public key;
authenticate that key with the same attestation. Do not disable APK signature
checking. See `vgw/packaging/README.md` in the matching Git tag for commands,
release scope and the Asterisk build recipe.

## License

The MIT license below applies to VGW's original code. Linked dependencies
retain their own licenses. See `THIRD-PARTY-NOTICES` alongside this file
for license texts and version-specific source links, including the source
for the unmodified `github.com/emiago/diago` library under MPL 2.0.
