# High Chaparral — AppSec Defense Factory test repository

This repository hosts the VGW penetration-test and remediation demo.

## VGW under test

`vgw/` is imported from the user-designated sanitized source snapshot. [Source provenance and per-file hashes](vgw/DEFENSEFACTORY-SOURCE.json) identify its exact original revision. It is a separate Go module.

The [VGW browser softphone](vgw/softphone/README.md) is a separately
packaged source-only companion for WebRTC PBX testing without a hardware
phone. PBX-extension calls require a WebRTC PBX; Eventphone calls through
the included VGW `--serve-byok` path specifically require Asterisk ARI.
The separate `--serve` mode only registers upstream. The Eventphone
option is disabled in the packaged page pending an owned HTTPS/PBX
integration; this is not an Asterisk-free
client and is not part of the pinned original gateway source snapshot.

The user performs the penetration test. Findings are triaged in [the Defense Factory Linear project](https://linear.app/jerkeby/project/appsec-defense-factory-vgw-demo-20a3edd5d494), then processed through manually invoked Codex skills on the host: intake → assessment → repair → verification → integration → deployment → confirmation → maintenance.

No scheduler or unattended remediation worker is installed for this demo. GitHub Actions runs the full standalone VGW Go race suite and both offline softphone browser cases on every PR. A separate [native Go fuzz workflow](vgw/docs/native-go-fuzzing.md) replays committed corpora on PRs and runs bounded candidate-generating campaigns on schedule or explicit dispatch. The current reviewed fuzz targets make no external calls, but hosted-runner egress is not technically denied. These checks do not deploy, use provider credentials or replace the user's manual penetration test. The redacted literal inventory remains available as an optional manual tool, with its package tests included in the Go suite. A baseline import is setup, not a remediation. Same-host verification is explicitly a rehearsal until independent identities and controlled acceptance permissions are evidenced. Merge alone does not establish deployed remediation.

The [OpenGrep candidate workflow](.opengrep/README.md) adds a second,
repository-owned static-analysis signal. It scans production and test/evidence
source separately with a checksum-pinned engine and committed rules, retaining
JSON, SARIF, exact target coverage and a deterministic receipt. Generic matches
are nonblocking candidates: they enter factory intake only after source triage
and clean-checkout reproduction establish a violated security property,
exposure and attack complexity. Accepted repository-owned rules may later be
promoted to blocking architectural fences through an explicit review.

The [VGW delivery structure](vgw/deploy/pipeline/README.md) now provides
a local Docker browser/Asterisk/VGW synthetic regression, content-pinned
candidate artifacts, and an opt-in QEMU user-network staging path for those
same committed bytes. Noll is the intended production promotion target,
but the gate deliberately refuses deployment while full Eventphone/media
and Noll-specific owner/rollback preconditions remain unverified.

The [VGW binary release runbook](vgw/packaging/README.md) covers the Debian
and OpenWrt packages, scheduled dependency checks, and Asterisk build inputs.

See [VGW testing notes](vgw/DEFENSEFACTORY-TESTING.md) for host commands, known snapshot limitations and safe scope. The full local factory workspace is `~/devel/defensefactory`; reusable skills are installed from its `skills/` directory.
