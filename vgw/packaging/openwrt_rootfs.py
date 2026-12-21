#!/usr/bin/env python3
"""Fetch a checksum-verified OpenWrt rootfs for the package canary."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from packages import BASE, PINS, SHA, command, fetch, run


def get_text(url, limit):
    return command("curl", "--fail", "--silent", "--show-error", "--proto", "=https",
                   "--max-time", "25", "--max-filesize", str(limit), url)


def signed_checksums(url):
    # The version listing is discovery only. A floating rootfs must still
    # match a checksum signed by the reviewed upstream release key.
    key = PINS["release_key"]
    with tempfile.TemporaryDirectory(prefix="openwrt-release-") as temp:
        root = Path(temp)
        public = fetch(f"https://raw.githubusercontent.com/openwrt/keyring/{key['commit']}/gpg/{key['file']}",
                       root / "openwrt.asc", key["sha256"], limit=8192)
        keyring = root / "openwrt.gpg"
        run("gpg", "--no-options", "--homedir", temp, "--batch", "--output", str(keyring), "--dearmor", str(public), timeout=15)
        for name, limit in (("sha256sums", 256 * 1024), ("sha256sums.asc", 4096)):
            run("curl", "--fail", "--silent", "--show-error", "--proto", "=https", "--connect-timeout", "10",
                "--max-time", "25", "--max-filesize", str(limit), "--output", str(root / name), url + name, timeout=30)
        sums = root / "sha256sums"
        run("gpgv", "--homedir", temp, "--keyring", str(keyring), str(root / "sha256sums.asc"), str(sums), timeout=15)
        return sums.read_text(encoding="ascii")


def rootfs(kind, follow):
    pin = PINS["rootfs"][kind]
    release, sha = pin["release"], pin["sha256"]
    if follow:
        version_list = json.loads(get_text("https://downloads.openwrt.org/.versions.json", 16000))["versions_list"]
        series = release.rsplit(".", 1)[0]
        versions = [v for v in version_list if isinstance(v, str) and
                    re.fullmatch(re.escape(series) + r"\.(?:0|[1-9][0-9]{0,3})", v)]
        if not versions:
            raise ValueError(f"Upstream OpenWrt series {series} is unavailable")
        latest = max(versions, key=lambda version: int(version.rsplit(".", 1)[1]))
        if int(latest.rsplit(".", 1)[1]) < int(release.rsplit(".", 1)[1]):
            raise ValueError("Upstream OpenWrt series pointer is older than its reviewed pin")
        release = latest
    name = f"openwrt-{release}-x86-64-rootfs.tar.gz"
    url = f"{BASE}/{release}/targets/x86/64/"
    if follow:
        rows = [line.split() for line in signed_checksums(url).splitlines()]
        matches = [row[0] for row in rows if len(row) == 2 and row[1].removeprefix("*") == name]
        if len(matches) != 1 or not SHA.fullmatch(matches[0]):
            raise ValueError("OpenWrt checksum list does not identify the selected rootfs")
        if release == pin["release"] and matches[0] != sha:
            raise ValueError("Upstream changed the rootfs for the pinned OpenWrt release")
        sha = matches[0]
    return url + name, sha, release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("apk", "ipk"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--follow-upstream", action="store_true")
    a = parser.parse_args()
    try:
        url, sha, release = rootfs(a.format, a.follow_upstream)
        fetch(url, a.output, sha, limit=64 * 1024**2)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"OpenWrt rootfs rejected: {exc}\n")
    print(f"OpenWrt {release} {a.format} rootfs checksum matched")


if __name__ == "__main__":
    main()
