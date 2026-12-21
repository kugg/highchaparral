"""Fail closed when an upstream release, bundled input or build preference drifts."""

import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import asterisk
import openwrt_rootfs as openwrt


def archive(path, members):
    with tarfile.open(path, "w:gz") as tar:
        for name, value in members:
            item = tarfile.TarInfo(name)
            if isinstance(value, bytes):
                item.size = len(value)
                tar.addfile(item, io.BytesIO(value))
            else:
                item.type, item.linkname = value
                tar.addfile(item)


class AsteriskInputs(unittest.TestCase):
    def test_stable_track_and_no_regression(self):
        version = asterisk.PIN["version"]
        track, minor, patch = (int(i) for i in version.split("."))
        new = f"{track}.{minor}.{patch+1}"
        sha = asterisk.PIN["sha256"]
        self.assertEqual(asterisk.current_checksum(f"{sha}  asterisk-{version}.tar.gz", track), (version, sha))
        asterisk.validate_release(new, "f" * 64, True)
        for wrong in (f"{track}.{minor}.{patch+1}-rc1", f"{track+1}.0.0", "../current"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                asterisk.current_checksum(f"{sha}  asterisk-{wrong}.tar.gz", track)
        for v, digest, follow in ((version, "f" * 64, True), (f"{track}.0.0", sha, True), (new, sha, False)):
            with self.subTest(version=v, follow=follow), self.assertRaises(ValueError):
                asterisk.validate_release(v, digest, follow)

    def test_bundled_versions_need_explicit_pin_review(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source.tar.gz"
            path = f"asterisk-{asterisk.PIN['version']}/third-party/versions.mak"
            bundled = asterisk.PIN["bundled"]
            versions = "".join(f"{dep.upper()}_VERSION={pin['version']}\n" for dep, pin in bundled.items()).encode("ascii")
            archive(source, [(path, versions)])
            self.assertEqual(set(asterisk.bundled_pins(source, asterisk.PIN["version"])),
                             {f"{dep}-{pin['version']}.tar.bz2" for dep, pin in bundled.items()})
            for value in (versions.replace(b"PJPROJECT_VERSION=", b"PJPROJECT_VERSION=9."), versions + versions):
                archive(source, [(path, value)])
                with self.assertRaisesRegex(ValueError, "bundled pjproject"):
                    asterisk.bundled_pins(source, asterisk.PIN["version"])

    def test_numeric_only_patch_is_exact_and_opt_in(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "res/res_pjsip/config_system.c"
            path.parent.mkdir(parents=True)
            raw = b"other\n" + asterisk.NUMERIC_ANCHOR + b"\n}\n"
            path.write_bytes(raw)
            pin = {**asterisk.PIN, "numeric_only_source_sha256": asterisk.digest(path)}
            with mock.patch.object(asterisk, "PIN", pin):
                with self.assertRaises(ValueError):
                    asterisk.numeric_only(root, "0.0.0")
                self.assertEqual(path.read_bytes(), raw)
                asterisk.numeric_only(root, pin["version"])
                self.assertIn(b'getenv("NOLL_NUMERIC_ONLY_PJSIP")', path.read_bytes())
                with self.assertRaises(ValueError):
                    asterisk.numeric_only(root, pin["version"])
                with self.assertRaisesRegex(ValueError, "exact reviewed Asterisk version"):
                    asterisk.build(root, root / "work", root / "out", 1, True, True)

    def test_build_preferences_cover_the_deployment_fixture(self):
        spec = importlib.util.spec_from_file_location("deploy_smoke", asterisk.HERE / "deploy-smoke.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        modules = set(asterisk.modules())
        self.assertLessEqual({*fixture.MODULES, "res_websocket_client", "res_pjsip_authenticator_digest", "res_pjsip_registrar",
                              "app_dial", "codec_alaw", "codec_ulaw"}, modules)
        self.assertNotIn("chan_sip", modules)

    def test_archive_shape_is_validated_before_extraction(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(asterisk, "run") as extract:
            path = Path(temp) / "source.tar.gz"
            valid = [("src/docs", (tarfile.DIRTYPE, "")), ("src/README", b"fixture"),
                     ("src/docs/alias", (tarfile.SYMTYPE, "../README"))]
            archive(path, valid)
            asterisk.unpack_source(path, Path(temp), "src")
            self.assertEqual(extract.call_count, 1)
            for member in (("src/../other", b"data"), ("other/data", b"data"), valid[1],
                           ("src/bad", (tarfile.SYMTYPE, "../../outside")),
                           ("src/bad", (tarfile.SYMTYPE, "docs/alias")), ("src/docs/alias/child", b"data")):
                with self.subTest(member=member):
                    archive(path, [*valid, member])
                    with self.assertRaises(ValueError):
                        asterisk.unpack_source(path, Path(temp), "src")
                    self.assertEqual(extract.call_count, 1)


class OpenWrtInputs(unittest.TestCase):
    def test_pinned_release_does_not_read_floating_inputs(self):
        with mock.patch.object(openwrt, "get_text") as listing, mock.patch.object(openwrt, "signed_checksums") as signed:
            for kind, pin in openwrt.PINS["rootfs"].items():
                url, sha, release = openwrt.rootfs(kind, False)
                self.assertTrue(url.endswith(f"/openwrt-{pin['release']}-x86-64-rootfs.tar.gz"))
                self.assertEqual((sha, release), (pin["sha256"], pin["release"]))
            listing.assert_not_called()
            signed.assert_not_called()

    def test_current_only_follows_stable_patches_in_the_pinned_series(self):
        release = openwrt.PINS["rootfs"]["apk"]["release"]
        series, patch = release.rsplit(".", 1)
        new = f"{series}.{int(patch)+1}"
        versions = [release, new, f"{series}.{int(patch)+2}-rc1", "999.1.1"]
        with mock.patch.object(openwrt, "get_text", return_value=json.dumps({"versions_list": versions})), \
                mock.patch.object(openwrt, "signed_checksums", return_value=f"{'a'*64} *openwrt-{new}-x86-64-rootfs.tar.gz\n") as signed:
            url, sha, selected = openwrt.rootfs("apk", True)
            self.assertEqual((selected, sha), (new, "a" * 64))
            signed.assert_called_once_with(url.rsplit("/", 1)[0] + "/")
            signed.side_effect = subprocess.CalledProcessError(1, "gpgv")
            with self.assertRaises(subprocess.CalledProcessError):
                openwrt.rootfs("apk", True)

    def test_floating_lane_rejects_replaced_pinned_bytes_and_downgrade(self):
        release = openwrt.PINS["rootfs"]["ipk"]["release"]
        name = f"openwrt-{release}-x86-64-rootfs.tar.gz"
        with mock.patch.object(openwrt, "get_text", return_value=json.dumps({"versions_list": [release]})), \
                mock.patch.object(openwrt, "signed_checksums", return_value=f"{'a'*64}  {name}\n"):
            with self.assertRaisesRegex(ValueError, "changed the rootfs"):
                openwrt.rootfs("ipk", True)
        older = release.rsplit(".", 1)[0] + ".0"
        with mock.patch.object(openwrt, "get_text", return_value=json.dumps({"versions_list": [older]})), \
                mock.patch.object(openwrt, "signed_checksums") as signed:
            with self.assertRaisesRegex(ValueError, "older than its reviewed pin"):
                openwrt.rootfs("ipk", True)
            signed.assert_not_called()
