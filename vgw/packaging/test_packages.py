"""Offline checks for inert payloads and the exact assets a tag can publish."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import packages


class Packages(unittest.TestCase):
    def test_only_stable_versions_can_be_tagged(self):
        self.assertEqual(packages.release_version(None), "0.0.0")
        self.assertEqual(packages.release_version("vgw-v1.20.3"), "1.20.3")
        for tag in ("", "v1.2.3", "vgw-v0.0.0", "vgw-v01.2.3", "vgw-v1.2", "vgw-v1.2.3-rc1", "vgw-v1.2.3\n"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                packages.release_version(tag)

    def test_payload_refuses_service_files_and_links(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("usr/bin/vgw", "usr/share/doc/vgw/README.md", "usr/share/doc/vgw/THIRD-PARTY-NOTICES"):
                packages.stage_file(root / name, b"synthetic\n", 0o755 if name.endswith("/bin/vgw") else 0o644)
            packages.verify_payload(root)
            exe = root / "usr/bin/vgw"
            exe.chmod(0o4755)
            with self.assertRaises(ValueError):
                packages.verify_payload(root)
            exe.unlink()
            exe.symlink_to("../share/doc/vgw/README.md")
            with self.assertRaises(ValueError):
                packages.verify_payload(root)
            exe.unlink()
            packages.stage_file(exe, b"synthetic\n", 0o755)
            packages.stage_file(root / "etc/init.d/vgw", b"synthetic\n", 0o755)
            with self.assertRaises(ValueError):
                packages.verify_payload(root)

    def test_tag_requires_main_ancestry_and_clean_exact_checkout(self):
        tag = "vgw-v1.2.3"
        commit = "1" * 40
        for tag_commit, dirty, ancestor, error in (
            (commit, "", True, None), (commit, "?? unexpected", True, ValueError),
            ("2" * 40, "", True, ValueError), (commit, "", False, subprocess.CalledProcessError),
        ):
            with self.subTest(tag_commit=tag_commit, dirty=dirty, ancestor=ancestor), \
                    mock.patch.object(packages, "command", side_effect=[tag_commit, dirty]), \
                    mock.patch.object(packages, "run", side_effect=None if ancestor else subprocess.CalledProcessError(1, "git")) as git:
                if error:
                    with self.assertRaises(error):
                        packages.verify_tag(tag, commit)
                else:
                    packages.verify_tag(tag, commit)
                    git.assert_called_once_with("git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main", cwd=packages.REPO)


class PublishAssets(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tag = "vgw-v1.2.3"
        self.commit = "a" * 40
        self.assets = packages.assets("1.2.3")
        self.manifest = {"schema": 1, "tag": self.tag, "version": "1.2.3", "commit": self.commit,
                         "linux_amd64_binary_sha256": "b" * 64, "files": {}}
        for name in self.assets:
            data = (b"-----BEGIN PUBLIC KEY-----\nZml4dHVyZQ==\n-----END PUBLIC KEY-----\n"
                    if name == packages.PUBKEY else ("synthetic " + name).encode("ascii"))
            (self.root / name).write_bytes(data)
            self.manifest["files"][name] = packages.digest(self.root / name)
        self.write_manifest()
        # Execute the real publish-step validator without GitHub or its token.
        workflow = (packages.REPO / ".github/workflows/vgw-release.yml").read_text(encoding="utf-8")
        heredoc = workflow.split("python3 -I - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
        self.validator = "\n".join(line[10:] for line in heredoc.splitlines())

    def write_manifest(self):
        (self.root / "release.json").write_text(json.dumps(self.manifest), encoding="ascii")
        (self.root / "SHA256SUMS").write_text("".join(f"{packages.digest(self.root / name)}  {name}\n"
                                                     for name in (*self.assets, "release.json")), encoding="ascii")

    def check(self, *, success=False, **variables):
        result = subprocess.run([sys.executable, "-I", "-c", self.validator], cwd=self.root, timeout=5,
                                env={**os.environ, "TAG": self.tag, "BUILT_COMMIT": self.commit, **variables}, capture_output=True)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode())

    def test_matching_assets_only(self):
        self.check(success=True)
        extra = self.root / "source.tar.gz"
        extra.touch()
        self.check()
        extra.unlink()
        key = self.root / packages.PUBKEY
        key.unlink()
        key.symlink_to(self.assets[0])
        self.check()

    def test_tag_and_commit_cannot_drift(self):
        self.check(TAG="vgw-v1.2.4")
        self.check(TAG="vgw-v0.0.0")
        self.check(BUILT_COMMIT="c" * 40)

    def test_key_asset_must_contain_only_the_public_key(self):
        key = self.root / packages.PUBKEY
        key.write_bytes(key.read_bytes() + b"unexpected trailing material\n")
        self.manifest["files"][key.name] = packages.digest(key)
        self.write_manifest()
        self.check()

    def test_checksums_and_manifest_both_bind_the_bytes(self):
        asset = self.root / self.assets[0]
        asset.write_bytes(b"changed")
        self.check()
        self.write_manifest()  # new checksum list, but old package digest in the manifest
        self.check()
        self.manifest["files"][asset.name] = packages.digest(asset)
        self.write_manifest()
        self.check(success=True)
        sums = self.root / "SHA256SUMS"
        rows = sums.read_text(encoding="ascii").splitlines()
        rows[-1] = rows[0]  # same count, but one duplicate and one missing asset
        sums.write_text("\n".join(rows) + "\n", encoding="ascii")
        self.check()
