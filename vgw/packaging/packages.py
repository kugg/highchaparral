#!/usr/bin/env python3
"""Build inert VGW packages for the Debian and OpenWrt x86-64 runtimes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
VGW = HERE.parent
REPO = VGW.parent
GO = (HERE / "go-version").read_text(encoding="ascii").strip()
PINS = json.loads((HERE / "openwrt.json").read_text(encoding="ascii"))
VERSION = r"(?:0|[1-9][0-9]{0,5})"
TAG = re.compile(rf"vgw-v({VERSION}\.{VERSION}\.{VERSION})")
SHA = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
BASE = "https://downloads.openwrt.org/releases"
PACKAGE = "vgw"
DESCRIPTION = "Highchaparral VoIP gateway executable"
MAINTAINER = "Highchaparral VGW <kugg@users.noreply.github.com>"
HOMEPAGE = "https://github.com/kugg/highchaparral/tree/main/vgw"
PUBKEY = "vgw-release.pem"
PAYLOAD = {
    Path("usr/bin/vgw"): 0o755,
    Path("usr/share/doc/vgw/README.md"): 0o644,
    Path("usr/share/doc/vgw/THIRD-PARTY-NOTICES"): 0o644,
}


def command(*argv, **kwargs):
    return subprocess.check_output(argv, text=True, **kwargs).strip()


def run(*argv, **kwargs):
    subprocess.run(argv, check=True, **kwargs)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def release_version(tag):
    if tag is None:
        return "0.0.0"
    match = TAG.fullmatch(tag)
    if not match or match[1] == "0.0.0":
        raise ValueError("Use a stable release tag in the form vgw-vMAJOR.MINOR.PATCH")
    return match[1]


def assets(version):
    return (f"vgw_{version}-1_amd64.deb", f"vgw_{version}-r1_x86_64.ipk", f"vgw-{version}-r1.apk", PUBKEY)


def fetch(url, dest, sha256, *, limit=500_000_000):
    if not SHA.fullmatch(sha256):
        raise ValueError("Unpinned input")
    if not dest.exists():
        run("curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
            "--proto-redir", "=https", "--connect-timeout", "15", "--max-time", "180",
            "--retry", "2", "--max-filesize", str(limit), "--output", str(dest), url)
    if not dest.is_file() or dest.is_symlink() or dest.stat().st_size > limit or digest(dest) != sha256:
        raise ValueError(f"Input checksum mismatch: {dest.name}")
    return dest


def stage_file(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(mode)


def verify_payload(root):
    directories = {parent for path in PAYLOAD for parent in path.parents} - {Path(".")}
    paths = {path.relative_to(root) for path in root.rglob("*")}
    if paths != directories | PAYLOAD.keys():
        raise ValueError("VGW package payload must contain only the executable and notices")
    for path in paths:
        info = (root / path).lstat()
        if path in directories:
            valid = stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755
        else:
            valid = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0 and
                     stat.S_IMODE(info.st_mode) == PAYLOAD[path])
        if not valid:
            raise ValueError("Unexpected VGW package payload metadata")


def archive_as_root(root, argv, env):
    fakeroot = () if os.geteuid() == 0 else ("fakeroot",)
    run(*fakeroot, "/bin/sh", "-ec", 'chown -R 0:0 "$1"; shift; exec "$@"', "sh", str(root), *argv, env=env)


def apk_identity_root(work, root):
    # mkpkg records names, not numeric IDs. The ImageBuilder tool can see
    # the real runner IDs even under fakeroot. Map just the builder's IDs
    # to the target root account, outside both the payload and the output.
    uid, gid = os.geteuid(), os.getegid()
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        if (info.st_uid, info.st_gid) != (uid, gid):
            raise ValueError("Unexpected APK staging owner")
    identities = work / "apk-identities"
    stage_file(identities / "etc/passwd", f"root:*:{uid}:{gid}::/:/bin/false\n".encode("ascii"))
    stage_file(identities / "etc/group", f"root:*:{gid}:\n".encode("ascii"))
    return identities


def write_notices(binary, root, env):
    # Attribute only dependencies actually linked into the executable. No
    # source archives or module caches are placed in either package.
    records = command("go", "version", "-m", str(binary), cwd=VGW, env=env).splitlines()
    linked = sorted(line.split()[1] for line in records if line.strip().startswith("dep\t"))
    paths = command("go", "list", "-m", "-f", "{{.Path}}\t{{.Dir}}", *linked, cwd=VGW, env=env).splitlines()
    if not linked or [row.split("\t")[0] for row in paths] != linked:
        raise ValueError("Unable to resolve linked module license paths")
    licenses = []
    goroot = Path(command("go", "env", "GOROOT", cwd=VGW, env=env))
    for mod, directory in [("Go standard library and toolchain", goroot),
                           *((name, Path(path)) for name, path in (row.split("\t") for row in paths))]:
        files = [p for p in sorted(directory.iterdir()) if p.is_file() and
                 re.match(r"(?i)^(licen[cs]e|copying|notice|patents)(?:[._-].*)?$", p.name)]
        if not files:
            raise ValueError(f"Missing license notice for linked dependency: {mod}")
        version = next((line.split()[2] for line in records
                        if line.strip().startswith("dep\t" + mod + "\t")), "go" + GO)
        source = (f"https://proxy.golang.org/{mod}/@v/{version}.zip" if mod in linked
                  else f"https://go.dev/dl/{version}.src.tar.gz")
        licenses.append(f"\nModule: {mod} {version}\nUpstream source: {source}\n".encode())
        for path in files:
            if path.stat().st_size > 256 * 1024:
                raise ValueError("License notice too large")
            licenses.extend((f"\n--- {mod}: {path.name} ---\n".encode(), path.read_bytes(), b"\n"))
    stage_file(root / "usr/share/doc/vgw/THIRD-PARTY-NOTICES", b"".join(licenses))


def verify_tag(tag, commit):
    if command("git", "rev-parse", "refs/tags/" + tag + "^{commit}", cwd=REPO) != commit:
        raise ValueError("Release tag does not identify this checkout")
    run("git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main", cwd=REPO)
    if command("git", "status", "--porcelain=v1", "--untracked-files=all", cwd=REPO):
        raise ValueError("Tagged builds require a clean checkout")


def build(output, inputs, tag):
    version = release_version(tag)
    commit = command("git", "rev-parse", "HEAD", cwd=REPO)
    if not COMMIT.fullmatch(commit):
        raise ValueError("Invalid source revision")
    if tag:
        verify_tag(tag, commit)
    epoch = command("git", "show", "-s", "--format=%ct", commit, cwd=REPO)
    inputs.mkdir(parents=True, exist_ok=True)
    output.mkdir(mode=0o700)
    env = {**{k: v for k, v in os.environ.items() if not k.startswith(("GO", "CGO")) or k in {"GOMODCACHE", "GOCACHE"}},
           "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": f"go{GO}",
           "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1",
           "SOURCE_DATE_EPOCH": epoch, "LC_ALL": "C"}
    if command("go", "version", cwd=VGW, env=env).split()[2] != "go" + GO:
        raise ValueError("Pinned Go toolchain required")
    run("go", "mod", "download", cwd=VGW, env=env, timeout=120)
    run("go", "mod", "verify", cwd=VGW, env=env, timeout=120)
    env["GOPROXY"] = "off"
    ib = PINS["imagebuilder"]
    ib_path = fetch(f"{BASE}/{ib['release']}/targets/x86/64/{ib['file']}", inputs / ib["file"], ib["sha256"])
    ipk = PINS["ipkg_build"]
    ipkg_build = fetch(f"https://raw.githubusercontent.com/openwrt/openwrt/{ipk['commit']}/scripts/ipkg-build",
                       inputs / "ipkg-build", ipk["sha256"], limit=32768)
    with tempfile.TemporaryDirectory(prefix="vgw-packaging-", dir=output.parent) as temp:
        work = Path(temp)
        run("tar", "--zstd", "--no-same-owner", "-xf", str(ib_path), "-C", temp)
        apk = work / ib["file"].removesuffix(".tar.zst") / "staging_dir/host/bin/apk"
        root = work / "payload"
        binary = root / "usr/bin/vgw"
        binary.parent.mkdir(parents=True)
        run("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=true", "-o", str(binary), "./cmd/vgw",
            cwd=VGW, env=env, timeout=180)
        info = command("go", "version", "-m", str(binary), cwd=VGW, env=env)
        if tag and not {f"build\tvcs.revision={commit}", "build\tvcs.modified=false"} <= {line.strip() for line in info.splitlines()}:
            raise ValueError("Built Go binary did not identify the clean tag commit")
        # Keep the existing three-file payload, including the complete MIT grant.
        stage_file(root / "usr/share/doc/vgw/README.md",
                   (HERE / "INSTALL.md").read_bytes() + b"\n" + (VGW / "LICENSE").read_bytes())
        write_notices(binary, root, env)
        verify_payload(root)
        binary_sha = digest(binary)
        # Use the same payload tree for the three formats. No package scripts,
        # service units, accounts or protected device paths are installed.
        deb, ipk_name, apk_name, key_name = assets(version)
        debroot = work / "deb"
        shutil.copytree(root, debroot)
        stage_file(debroot / "DEBIAN/control", (
            f"Package: {PACKAGE}\nVersion: {version}-1\nArchitecture: amd64\n"
            f"Maintainer: {MAINTAINER}\nSection: net\nPriority: optional\nDepends: ca-certificates\n"
            f"Homepage: {HOMEPAGE}\nDescription: {DESCRIPTION}\n").encode("ascii"))
        run("dpkg-deb", "--root-owner-group", "--build", str(debroot), str(output / deb), env=env)

        ipkroot = work / "ipk"
        shutil.copytree(root, ipkroot)
        stage_file(ipkroot / "CONTROL/control", (
            f"Package: {PACKAGE}\nVersion: {version}-r1\nArchitecture: x86_64\nDepends: ca-bundle\n"
            f"Maintainer: {MAINTAINER}\nSection: net\nInstalled-Size: 0\nDescription: {DESCRIPTION}\n").encode("ascii"))
        archive_as_root(ipkroot, ("/bin/sh", str(ipkg_build), str(ipkroot), str(output)), env)

        # One short-lived build key per release/canary. Its public half is an
        # attested asset; the private half never leaves the build workspace.
        key = work / "apk-signing-key.pem"
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", str(key))
        run("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(output / key_name))
        for path in (root, *root.rglob("*")):
            os.utime(path, (int(epoch), int(epoch)))
        identities = apk_identity_root(work, root)
        run(str(apk), "--root", str(identities), "mkpkg", "--sign-key", str(key),
            "--info", "name:vgw", "--info", f"version:{version}-r1",
            "--info", "arch:x86_64", "--info", f"description:{DESCRIPTION}", "--info", "origin:vgw",
            "--info", "depends:ca-bundle", "--info", f"url:{HOMEPAGE}", "--files", str(root),
            "--output", str(output / apk_name), env=env)
    for name in assets(version):
        if not (output / name).is_file() or not (output / name).stat().st_size:
            raise ValueError("Expected package asset missing")
    manifest = {"schema": 1, "version": version, "tag": tag, "commit": commit, "go": GO,
                "linux_amd64_binary_sha256": binary_sha, "openwrt_imagebuilder_sha256": ib["sha256"],
                "files": {name: digest(output / name) for name in assets(version)}}
    stage_file(output / "release.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii"))
    stage_file(output / "SHA256SUMS", "".join(f"{digest(output / name)}  {name}\n"
               for name in sorted((*assets(version), "release.json"))).encode("ascii"))
    print(f"Built VGW {version}: Debian amd64, OpenWrt x86_64 APK and IPK")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--build", action="store_true", help="make the versioned packages")
    cli.add_argument("--output", type=Path, help="fresh artifact directory with an existing parent")
    cli.add_argument("--inputs", type=Path, help="checked download directory")
    cli.add_argument("--tag", help="existing stable release tag for a clean tagged build")
    args = cli.parse_args()
    if not args.build:
        print("Plan: build one VGW Linux/amd64 executable, then package it as DEB, APK and IPK.")
        return
    if not args.output or not args.inputs:
        cli.error("--build requires --output and --inputs")
    os.umask(0o022)
    try:
        build(args.output.absolute(), args.inputs.absolute(), args.tag)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        cli.exit(1, f"VGW package build failed: {exc}\n")


if __name__ == "__main__":
    main()
