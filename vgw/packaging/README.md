# VGW binary releases

Use a specific [`kugg/highchaparral` GitHub release](https://github.com/kugg/highchaparral/releases)
tag for each install. All formats contain the same Linux/amd64 `cmd/vgw`
executable, `/usr/bin/vgw`, and two files under `/usr/share/doc/vgw/`.
`README.md` contains VGW's [MIT license](../LICENSE). `THIRD-PARTY-NOTICES`
includes dependency licenses and links to their exact source versions,
including the unmodified [MPL 2.0 diago library](https://github.com/emiago/diago).

| Target | Asset | Runtime dependency |
| --- | --- | --- |
| Debian Bookworm, amd64 | `vgw_VERSION-1_amd64.deb` | `ca-certificates` |
| OpenWrt 25.12, x86/64 | `vgw-VERSION-r1.apk` | `ca-bundle` |
| OpenWrt 24.10, x86/64 | `vgw_VERSION-r1_x86_64.ipk` | `ca-bundle` |

The packages have no maintainer scripts, service units, or configuration.
The site owns its non-root identity, configuration, [ARI trust](../docs/ari-peer-provisioning.md),
service definition, and persistent state. `--serve-byok` supports the browser
BYOK flow; `--serve` maintains registration and can use a separately
provisioned [persistent call line](../docs/persistent-calling.md). For a service already in use,
follow its host's update and rollback controller rather than overwriting
its executable with a package-manager install. See the [changelog](../CHANGELOG.md)
for upgrade notes.

## Verify before installing

On a trusted controller with current GitHub CLI and GNU `sha256sum`, pick
the exact reviewed tag. Download to a fresh directory, authenticate the
checksum list before using it, and verify all six downloaded files against
the release workflow, source tag and commit:

```bash
set -euo pipefail
umask 077
repo=kugg/highchaparral
tag=vgw-v1.2.3                     # replace with the reviewed release tag
version=${tag#vgw-v}
commit=$(gh api "repos/$repo/commits/refs/tags/$tag" --jq .sha)
stage=$(mktemp -d)
cd "$stage"
gh release download "$tag" --repo "$repo"
for file in SHA256SUMS release.json vgw-release.pem \
            "vgw_${version}-1_amd64.deb" "vgw-${version}-r1.apk" "vgw_${version}-r1_x86_64.ipk"; do
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/vgw-release.yml" \
    --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners
done
sha256sum --strict -c SHA256SUMS
```

For a **fresh standalone install**, transfer the verified asset to the
matching target and install it with the platform package manager. Set the
applicable variables below to the exact local paths. Install the CA dependency
from the target's signed distro feed first if needed.

```sh
# Debian, as root
dpkg -i "$deb"
# OpenWrt 24.10, as root
opkg install "$ipk"
# OpenWrt 25.12, as root; scope this invocation to the attested APK key
umask 077
keys=$(mktemp -d)
cp "$public_key" "$keys/vgw-release.pem"
apk --keys-dir "$keys" --no-network --repositories-file /dev/null add "$apk"
```

Remove the temporary key copy and directory after the install attempt. Keep
the verified release set on the controller; each APK build has its own
public key. Check the installed executable against
`linux_amd64_binary_sha256` in `release.json`, then use the site-specific
non-root start and health check. Retain the prior verified package/key
and matching service definition for a rollback. A package reinstall alone
cannot reconcile a call journal, change modes, or restore a site's trust.

## CI and release procedure

[`vgw-release.yml`](../../.github/workflows/vgw-release.yml) uses one package
build and three deployment jobs. PR and main runs use the reviewed Asterisk
and OpenWrt rootfs pins. The daily run at **07:19 UTC** and `workflow_dispatch`
follow the current Asterisk **20 LTS** stable version and the highest stable
patch in each of the pinned OpenWrt series. OpenWrt floating rootfs checksums
must verify against the pinned upstream signing key. Debian and OpenWrt
system packages are resolved from signed distro feeds in both lanes. The Go
toolchain stays on [`go-version`](go-version); Go/npm dependency changes go
through the existing Dependabot PRs.

While preparing the disposable OpenWrt runtime, CI retries an individual
download after 2 and 4 seconds for a network failure or HTTP 500, 502, 503
or 504. It buffers `apk`'s stream until a transfer succeeds. Other HTTP
errors and TLS, signature or checksum failures still fail the job. The
retry helper is scoped to the image build.

The deployment jobs install the exact package bytes into disposable roots
with `--network=none`, authenticate loopback Asterisk ARI, and wait for an
unprivileged VGW BYOK reservation and clean stop. They verify the package
payload is removed and check that system identity files did not change.
These are package/runtime checks. Firmware, browser media, real calls, ATA
hardware and site service files each have their own acceptance tests.

After the workflow is on `main`, use the Actions page or
`gh workflow run vgw-release.yml --repo kugg/highchaparral --ref main` for
a fresh dependency check. An upstream change that breaks a lane stays a
failed check until reviewed. The workflow never uses site secrets or SSH.

1. Review the dependency notices and source links, the green main build
   and its three package deployment jobs. Run the current-dependency check
   against that same commit before tagging.
2. With the reviewed main commit selected, create an annotated stable tag
   `vgw-vMAJOR.MINOR.PATCH` and push **only that tag** to the canonical
   repository. `0.0.0` is reserved for unattested canary builds.
3. Check the tagged run. Its publish job is limited to a tag push in the
   canonical repository, a clean build of a commit reachable from `main`,
   and three green deployment jobs. It rechecks release asset hashes and
   binds the release to the remote tag. GitHub attests the three packages,
   `vgw-release.pem`, `release.json` and `SHA256SUMS` before publication.
4. Verify the published assets using the commands above. Retain the previous
   tag and bytes; fix failures in a reviewed commit/new tag rather than
   moving a published tag or replacing its files.

## Asterisk source build and repin

[`asterisk.json`](asterisk.json) pins Asterisk **20.22.0**, bundled PJProject
**2.17** and Jansson **2.15.1**. [`asterisk.modules`](asterisk.modules) is
the Menuselect list for ARI, PJSIP/WSS, RTP/SRTP and PCMA/PCMU. Dependencies
are fetched from their upstream URLs, SHA-256 verified and built offline.
Only the recipe, pins and module preferences are in this repository. The
release assets contain VGW, not the build image or upstream source archives.
The Debian canary builds Asterisk and those two bundled inputs; the system
library closure uses distro packages. OpenWrt canaries use the matching
OpenWrt Asterisk packages, not this Debian build.

On a disposable Linux/amd64 builder, use the toolchain and dev packages in
[`debian-asterisk.Dockerfile`](debian-asterisk.Dockerfile). Either build that
Dockerfile with BuildKit or run the recipe directly:

```sh
python3 -B asterisk.py                         # plan (from vgw/packaging)
python3 -B asterisk.py fetch --inputs "$inputs" # fresh directory; permits HTTPS
# Run the next command in the builder with network access disabled:
python3 -B asterisk.py build --inputs "$inputs" --work "$work" --stage "$stage"
```

The staged `usr/share/doc/vgw-asterisk/build.json` records actual source
hashes, requested modules and the optional patch choice. The default and
scheduled paths do not apply the patch. To build the exact pinned source with
the numeric-only PJSIP option, use `--numeric-only-pjsip` or the Docker build
argument `ASTERISK_TRACK=numeric-only`. The patched build requires an explicit
`VGW_NUMERIC_ONLY_PJSIP=1` at runtime to enable it. This does not change host DNS.

To repin, review the upstream release notes and checksums, update the version
and SHA-256 together, and check `third-party/versions.mak`. If PJProject or
Jansson changed, update the affected bundle's version, upstream archive
commit and checksum in the same change. Recheck the numeric-only source
anchor and exact source hash before using this option on a new pin.
Review module changes against the matching runtime. For an OpenWrt update,
review the signed release sums and update the applicable rootfs and build
tool pins separately. Re-run the Python contracts, the pinned and current
CI runs, and the relevant host's isolated rehearsal before promotion.
