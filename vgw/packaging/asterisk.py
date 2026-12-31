#!/usr/bin/env python3
"""Fetch upstream Asterisk and build the selected PBX modules into a staging root."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
import tarfile

from packages import COMMIT, SHA, command, digest, fetch, run, stage_file


HERE = Path(__file__).resolve().parent
PIN = json.loads((HERE / "asterisk.json").read_text(encoding="ascii"))
UPSTREAM = "https://downloads.asterisk.org/pub/telephony/asterisk"
VERSION = r"[1-9][0-9]{0,2}\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})"
NUMERIC_OPT = b"VGW_NUMERIC_ONLY_PJSIP"
NUMERIC_ANCHOR = (b"static int system_create_resolver_and_set_nameservers(void *data)\n"
                  b"{\n\tstruct ao2_container *discovered_nameservers;")
NUMERIC_PATCH = (b"\t/* Numeric-only PJSIP is a runtime opt-in, not a host DNS change. */\n"
                 b'\tconst char *numeric_only = getenv("' + NUMERIC_OPT + b'");\n'
                 b"\tif (numeric_only && strcmp(numeric_only, \"1\") == 0) {\n"
                 b"\t\treturn 0;\n\t}\n")


def current_checksum(line, track):
    match = re.fullmatch(rf"({SHA.pattern})\s+\*?asterisk-({VERSION})\.tar\.gz", line.strip())
    if not match or int(match[2].split(".")[0]) != track:
        raise ValueError("Invalid upstream Asterisk LTS checksum entry")
    return match[2], match[1]


def validate_release(version, sha, follow):
    if not re.fullmatch(VERSION, version) or not SHA.fullmatch(sha) or int(version.split(".")[0]) != PIN["track"]:
        raise ValueError("Invalid Asterisk release pin")
    if (version, sha) == (PIN["version"], PIN["sha256"]):
        return
    if not follow:
        raise ValueError("Asterisk input receipt does not match the pinned release")
    if tuple(map(int, version.split("."))) < tuple(map(int, PIN["version"].split("."))):
        raise ValueError("Upstream current pointer is older than the reviewed pin")
    if version == PIN["version"]:
        raise ValueError("Upstream changed the archive for the pinned Asterisk version")


def modules():
    items = (HERE / "asterisk.modules").read_text(encoding="ascii").split()
    if not items or len(items) != len(set(items)) or any(not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", name) for name in items):
        raise ValueError("Invalid Asterisk module preference list")
    return items


def bundled_pins(archive, version):
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember(f"asterisk-{version}/third-party/versions.mak")
        if not member.isfile() or not 1 <= member.size <= 8192:
            raise ValueError("Invalid upstream bundled dependency manifest")
        config = tar.extractfile(member).read().decode("ascii")
    output = {}
    for name in ("pjproject", "jansson"):
        values = re.findall(rf"(?m)^{name.upper()}_VERSION=([0-9]+(?:\.[0-9]+){{1,3}})$", config)
        pin = PIN["bundled"][name]
        if values != [pin["version"]] or not COMMIT.fullmatch(pin["commit"]) or not SHA.fullmatch(pin["sha256"]):
            raise ValueError(f"Upstream Asterisk changed bundled {name}; update its version, commit and SHA-256 pin")
        output[f"{name}-{pin['version']}.tar.bz2"] = (name, pin)
    return output


def download(inputs, follow):
    inputs.mkdir(mode=0o700)
    version, sha = PIN["version"], PIN["sha256"]
    if follow:
        latest = command("curl", "--fail", "--silent", "--show-error", "--proto", "=https",
                         "--max-time", "25", "--max-filesize", "4096", f"{UPSTREAM}/asterisk-{PIN['track']}-current.sha256")
        version, sha = current_checksum(latest, PIN["track"])
    validate_release(version, sha, follow)
    name = f"asterisk-{version}.tar.gz"
    archive = fetch(f"{UPSTREAM}/releases/{name}", inputs / name, sha, limit=64 * 1024**2)
    dep_hashes = {}
    for filename, (dep, pin) in bundled_pins(archive, version).items():
        url = f"https://raw.githubusercontent.com/asterisk/third-party/{pin['commit']}/{dep}/{pin['version']}/{filename}"
        fetch(url, inputs / filename, pin["sha256"], limit=20 * 1024**2)
        dep_hashes[filename] = pin["sha256"]
    record = {"version": version, "asterisk_sha256": sha, "bundled_sha256": dep_hashes}
    stage_file(inputs / "inputs.json", (json.dumps(record, sort_keys=True) + "\n").encode("ascii"))
    print(f"Verified Asterisk {version} and its pinned bundled dependencies")


def numeric_only(source, version):
    if version != PIN["version"]:
        raise ValueError("Review the numeric-only PJSIP patch against the new Asterisk source before using it")
    file = source / "res/res_pjsip/config_system.c"
    raw = file.read_bytes()
    if digest(file) != PIN["numeric_only_source_sha256"] or raw.count(NUMERIC_ANCHOR) != 1 or NUMERIC_OPT in raw:
        raise ValueError("Numeric-only PJSIP source anchor drifted")
    patch = NUMERIC_ANCHOR.replace(b"\tstruct", NUMERIC_PATCH + b"\tstruct", 1)
    file.write_bytes(raw.replace(NUMERIC_ANCHOR, patch, 1))


def unpack_source(archive, work, top):
    # Debian 12's Python 3.11 need not have tarfile's extraction filters.
    # Validate the archive before handing its verified bytes to GNU tar.
    names, links, total = set(), {}, 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            path = PurePosixPath(member.name)
            if (not path.parts or path.parts[0] != top or member.name != str(path) or
                    ".." in path.parts or "\\" in member.name or not member.name.isprintable() or
                    member.name in names or member.size < 0 or not (member.isdir() or member.isfile() or member.issym())):
                raise ValueError("Invalid upstream Asterisk archive member")
            names.add(member.name)
            total += member.size
            if len(names) > 16000 or total > 256 * 1024**2:
                raise ValueError("Asterisk source archive exceeds extraction bounds")
            if member.issym():
                # The release uses relative links and a few leading ../
                # references. Do not normalize mid-path traversal through
                # a potentially symlinked directory into a different path.
                relative = member.linkname
                while relative.startswith("../"):
                    relative = relative[3:]
                target = PurePosixPath(posixpath.normpath(posixpath.join(str(path.parent), member.linkname)))
                if (not target.parts or target.parts[0] != top or not relative or
                        ".." in PurePosixPath(relative).parts or "\\" in member.linkname or not member.linkname.isprintable()):
                    raise ValueError("Asterisk source symlink leaves the upstream tree")
                links[member.name] = target
    if any(str(parent) in links for name in names for parent in PurePosixPath(name).parents):
        raise ValueError("Asterisk source archive writes through a symlink")
    if any(str(target) not in names or any(str(path) in links for path in (target, *target.parents))
           for target in links.values()):
        raise ValueError("Asterisk source archive has a dangling or chained symlink")
    run("tar", "--no-same-owner", "--no-same-permissions", "-xzf", str(archive), "-C", str(work), timeout=120)


def build(inputs, work, stage, jobs, follow, numeric_only_pjsip):
    if follow and numeric_only_pjsip:
        raise ValueError("The numeric-only patch requires the exact reviewed Asterisk version")
    saved = json.loads((inputs / "inputs.json").read_text(encoding="ascii"))
    version, sha = saved["version"], saved["asterisk_sha256"]
    validate_release(version, sha, follow)
    archive = inputs / f"asterisk-{version}.tar.gz"
    if digest(archive) != sha:
        raise ValueError("Asterisk archive checksum mismatch")
    bundles = bundled_pins(archive, version)
    if saved["bundled_sha256"] != {name: pin["sha256"] for name, (_, pin) in bundles.items()} or any(
            digest(inputs / name) != pin["sha256"] for name, (_, pin) in bundles.items()):
        raise ValueError("Asterisk dependency checksum mismatch")
    work.mkdir(mode=0o700)
    stage.mkdir(mode=0o755)
    unpack_source(archive, work, f"asterisk-{version}")
    source = work / f"asterisk-{version}"
    if numeric_only_pjsip:
        numeric_only(source, version)
    run("./configure", "--libdir=/usr/local/lib", "--with-pjproject-bundled", "--with-jansson-bundled",
        "--without-libjwt", f"--with-externals-cache={inputs}", cwd=source, timeout=240)
    run("make", "menuselect.makeopts", cwd=source, timeout=180)
    categories = ("APPS", "BRIDGES", "CDR", "CEL", "CHANNELS", "CODECS", "FORMATS", "FUNCS", "PBX",
                  "RES", "ADDONS", "UTILS", "AGIS", "CORE_SOUNDS", "EXTRA_SOUNDS", "MOH")
    requested = modules()
    argv = [arg for cat in categories for arg in ("--disable-category", f"MENUSELECT_{cat}")]
    argv += ["--disable", "BUILD_NATIVE"]
    argv += [arg for item in requested for arg in ("--enable", item)]
    run("menuselect/menuselect", *argv, "menuselect.makeopts", cwd=source, timeout=60)
    # The upstream bundled Jansson recipe invokes a nested literal `make`.
    # Finish third-party builds serially so they don't inherit a closed
    # GNU make jobserver, then compile Asterisk and its modules in parallel.
    run("make", "-j1", "third-party", "NOISY_BUILD=yes", cwd=source, timeout=1200)
    run("make", f"-j{jobs}", cwd=source, timeout=1800)
    run("make", "-j1", "install", f"DESTDIR={stage}", cwd=source, timeout=240)
    moddir = stage / "usr/local/lib/asterisk/modules"
    missing = [item for item in requested if not (moddir / f"{item}.so").is_file()]
    if missing:
        raise ValueError("Requested Asterisk modules were not built: " + ", ".join(missing))
    stage_file(stage / "usr/share/doc/vgw-asterisk/build.json", (json.dumps(
        {**saved, "modules": requested, "numeric_only_pjsip": numeric_only_pjsip}, sort_keys=True) + "\n").encode("ascii"))
    stage_file(stage / "usr/share/doc/vgw-asterisk/COPYING", (source / "COPYING").read_bytes())
    print(f"Staged Asterisk {version} ({len(requested)} requested modules)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "fetch", "build"), nargs="?", default="plan")
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--stage", type=Path)
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 2))
    parser.add_argument("--follow-upstream", action="store_true", help="select the current stable patch on the pinned LTS track for a canary")
    parser.add_argument("--numeric-only-pjsip", action="store_true", help="build the pinned numeric-only PJSIP opt-in")
    a = parser.parse_args()
    if a.action == "plan":
        print(f"Plan: Asterisk {PIN['version']}, upstream PJProject/Jansson and {len(modules())} requested modules")
        return
    if not a.inputs or (a.action == "build" and (not a.work or not a.stage or not 1 <= a.jobs <= 16)):
        parser.error("--inputs is required; build also needs fresh --work and --stage and 1–16 jobs")
    if a.follow_upstream and a.numeric_only_pjsip:
        parser.error("The numeric-only patch requires the exact reviewed Asterisk version")
    os.umask(0o022)
    try:
        if a.action == "fetch":
            download(a.inputs.absolute(), a.follow_upstream)
        else:
            build(a.inputs.absolute(), a.work.absolute(), a.stage.absolute(), a.jobs, a.follow_upstream, a.numeric_only_pjsip)
    except (OSError, KeyError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Asterisk recipe failed: {exc}\n")


if __name__ == "__main__":
    main()
