"""Exercise the CI downloader with opkg's file and apk's streaming arguments."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


HELPER = Path(__file__).with_name("openwrt-wget.sh")


class OpenWrtFetch(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.url = "https://feeds.invalid/package?test=private&n=1"
        self.env = {"PATH": self.tmp + os.pathsep + os.defpath, "TMPDIR": self.tmp}
        # Fail after writing more bytes than a subsequent success. Reusing an
        # incomplete stream or appending to a partial file corrupts the result.
        self.stub("uclient-fetch", r'''
printf '%s\n' "$@" >>calls
while [ "$1" != -O ]; do shift; done
if [ "$2" != - ]; then exec >"$2"; fi
if [ ! -f retried ] || [ "$FAIL_ALWAYS" = yes ]; then
    printf 'partial bytes'
    exit "$FAIL_CODE"
fi
printf 'ok\000data'
''')
        self.stub("sleep", 'printf "%s\\n" "$1" >>retried\n')

    def stub(self, name, script):
        path = self.root / name
        path.write_text("#!/bin/sh\nset -eu\n" + script, encoding="ascii")
        path.chmod(0o700)

    def fetch(self, args, code=4, always=False):
        result = subprocess.run(["/bin/sh", str(HELPER), *args], cwd=self.tmp, timeout=5,
                                env={**self.env, "FAIL_CODE": str(code), "FAIL_ALWAYS": "yes" if always else "no"},
                                capture_output=True)
        self.assertNotIn(self.url.encode(), result.stderr)
        self.assertEqual(list(self.root.glob("vgw-fetch.*")), [])
        return result

    def test_apk_only_receives_complete_bytes(self):
        args = ["-q", "-T", "30", self.url, "-O", "-"]
        result = self.fetch(args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"ok\x00data")
        self.assertEqual((self.root / "calls").read_text().splitlines(), args * 2)

    def test_opkg_replaces_partial_download(self):
        args = ["-q", "-O", "package file", self.url]
        result = self.fetch(args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual((self.root / "package file").read_bytes(), b"ok\x00data")
        self.assertEqual((self.root / "calls").read_text().splitlines(), args * 2)

    def test_exhaustion_preserves_network_error(self):
        args = ["-q", "-T", "30", self.url, "-O", "-"]
        result = self.fetch(args, always=True)
        self.assertEqual(result.returncode, 4)
        self.assertEqual(result.stdout, b"")
        self.assertEqual((self.root / "calls").read_text().splitlines(), args * 3)
        self.assertEqual((self.root / "retried").read_text().splitlines(), ["2", "4"])

    def test_permanent_errors_are_not_retried(self):
        args = ["-q", "-T", "30", self.url, "-O", "-"]
        for code in (3, 5, 8):  # local I/O, certificate, HTTP
            with self.subTest(code=code):
                result = self.fetch(args, code=code)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stdout, b"")
                self.assertFalse((self.root / "retried").exists())
        self.assertEqual((self.root / "calls").read_text().splitlines(), args * 3)
