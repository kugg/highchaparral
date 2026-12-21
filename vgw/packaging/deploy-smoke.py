#!/usr/bin/env python3
"""Install the exact VGW package and test pinned BYOK/ARI in a disposable Linux root."""

import argparse
import base64
from contextlib import ExitStack
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import stat
import struct
import subprocess
import tempfile
import time


UID = 24680
PBX_UID = 24681
BIN = Path("/usr/bin/vgw")
ASTERISK = "/usr/sbin/asterisk"
PAYLOAD = Path("/payload")
PORT = 18089
ORIGIN = "https://voice.invalid"
CGI = "/cgi-bin/vgw"
MODULES = (
    "res_sorcery_config", "res_sorcery_memory", "res_sorcery_astdb", "app_stasis", "bridge_simple", "res_http_websocket",
    "res_stasis", "res_stasis_recording", "res_stasis_answer", "res_stasis_playback", "res_stasis_snoop", "res_ari_model",
    "res_ari", "res_ari_events", "res_ari_channels", "res_ari_bridges", "res_pjproject", "res_pjsip", "res_pjsip_session",
    "res_pjsip_pubsub", "res_pjsip_sdp_rtp", "res_pjsip_transport_websocket", "res_rtp_asterisk", "res_rtp_multicast",
    "res_srtp", "chan_pjsip", "chan_rtp",
)
DOCUMENTS = (Path("/usr/share/doc/vgw/README.md"), Path("/usr/share/doc/vgw/THIRD-PARTY-NOTICES"))
IDENTITY_FILES = tuple(Path("/etc") / name for name in ("passwd", "group", "shadow", "gshadow"))
FIXTURE_FS = Path("/dev/shm")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def active_interfaces():
    # Linux may create administratively down tunnel placeholders (tunl0,
    # sit0, gre0, etc.) even with Docker's null network driver.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        return {name for _, name in socket.if_nameindex()
                if struct.unpack_from("@H", fcntl.ioctl(probe, 0x8913, struct.pack("16s24x", name.encode())), 16)[0] & 1}


def command(*argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=30, **kwargs)


def install(kind):
    manifest = json.loads((PAYLOAD / "release.json").read_text(encoding="ascii"))
    ext = "." + kind
    [asset] = [PAYLOAD / name for name in manifest["files"] if name.endswith(ext) and Path(name).name == name]
    require(hashlib.sha256(asset.read_bytes()).hexdigest() == manifest["files"][asset.name], "wrong package digest")
    require(not any(os.path.lexists(path) for path in (BIN, *DOCUMENTS)), "VGW already installed in the disposable image")
    if kind == "deb":
        # Debian's slim image omits documentation by default; include this
        # package's files for the fixture's install/removal assertion.
        command("dpkg", "--path-include=/usr/share/doc/vgw/*", "-i", str(asset))
    elif kind == "apk":
        key = PAYLOAD / "vgw-release.pem"
        raw = key.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == manifest["files"][key.name], "wrong build key digest")
        apk = ["apk", "--no-network", "--repositories-file", "/dev/null"]
        untrusted = subprocess.run([*apk, "add", str(asset)], capture_output=True, timeout=15)
        require(untrusted.returncode != 0 and b"untrusted" in (untrusted.stderr + untrusted.stdout).lower(),
                "APK did not reject the key before provisioning")
        with tempfile.TemporaryDirectory(prefix="vgw-apk-keys-") as temp:
            with (Path(temp) / key.name).open("xb") as dest:
                dest.write(raw)
            command(*apk, "--keys-dir", temp, "add", str(asset))
    else:
        command("opkg", "install", str(asset))
    require(hashlib.sha256(BIN.read_bytes()).hexdigest() == manifest["linux_amd64_binary_sha256"],
            "installed binary differs from the release")
    for path in (BIN, *DOCUMENTS):
        info = path.lstat()
        mode = 0o755 if path == BIN else 0o644
        require(stat.S_ISREG(info.st_mode) and info.st_size > 0 and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == mode,
                f"unexpected {path.name} metadata: uid={info.st_uid} gid={info.st_gid} mode={info.st_mode:o}")
    require(DOCUMENTS[0].read_bytes().endswith(Path("/vgw-license").read_bytes()), "VGW license missing from package")
    notices = DOCUMENTS[1].read_bytes()
    require(b"Mozilla Public License Version 2.0" in notices and
            b"https://proxy.golang.org/github.com/emiago/diago/@v/" in notices, "diago source notice missing")
    for path in ("/etc/voip-gateway", "/etc/init.d/vgw", "/etc/init.d/vgw-byok", "/lib/systemd/system/vgw.service",
                 "/usr/lib/systemd/system/vgw.service"):
        require(not os.path.lexists(path), "VGW installation must be inert")


def wait_for(check, proc):
    until = time.monotonic() + 15
    while time.monotonic() < until and proc.poll() is None:
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise ValueError("service readiness deadline or premature exit")


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def write(path, text, owner):
    # Keep the test configuration on the container's private tmpfs. Set
    # restrictive permissions at creation, before writing any bytes.
    require(path.is_relative_to(FIXTURE_FS), "fixture outside private memory filesystem")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(text.encode("ascii"))
        stream.flush()
        os.fchown(stream.fileno(), owner, owner)


def ari_get(tls, cert_der, auth=None):
    conn = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=2, context=tls)
    try:
        conn.connect()
        require(conn.sock.getpeercert(binary_form=True) == cert_der, "unexpected ARI leaf")
        conn.request("GET", "/ari/channels", headers={"Authorization": auth} if auth else {})
        response = conn.getresponse()
        return response.status, response.read(4096)
    finally:
        conn.close()


def byok_post(sock, origin):
    payload = b'{"identity":"synthetic","password":"test-only","destination":"1234","nonce":"' + secrets.token_hex(16).encode() + b'"}'
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(str(sock))
        headers = (f"POST {CGI} HTTP/1.1\r\nHost: voice.invalid\r\nOrigin: {origin}\r\n"
                   f"Content-Type: application/json\r\nX-VGW-Client: softphone-v1\r\n"
                   f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n")
        client.sendall(headers.encode("ascii") + payload)
        response = http.client.HTTPResponse(client)
        try:
            response.begin()
            return response.status, response.read(128)
        finally:
            response.close()


def smoke(kind, root):
    root.chmod(0o711)
    for child, owner in (("conf", UID), ("state", UID), ("run", UID), ("pbx", PBX_UID), ("pbx-data", PBX_UID)):
        path = root / child
        path.mkdir(mode=0o700)
        os.chown(path, owner, owner)
    cert, key = root / "pbx/ari.crt", root / "pbx/ari.key"
    command("openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=VGW CI ARI", "-addext", "subjectAltName=IP:127.0.0.1",
            "-days", "1", "-keyout", str(key), "-out", str(cert), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for path in (key, cert):
        os.chown(path, PBX_UID, PBX_UID)
        path.chmod(0o600)
    write(root / "conf/ari-peer.pem", cert.read_text(encoding="ascii"), UID)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cafile=str(cert))
    cert_der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
    password = secrets.token_hex(18)
    authorization = "Basic " + base64.b64encode(f"ci-ari:{password}".encode()).decode()
    conf = root / "pbx/asterisk.conf"
    module_dir = Path("/usr/local/lib/asterisk/modules" if kind == "deb" else "/usr/lib/asterisk/modules")
    datadir = "/var/lib/asterisk" if kind == "deb" else "/usr/share/asterisk"
    write(conf, f"""[directories]
astetcdir => {root}/pbx
astmoddir => {module_dir}
astvarlibdir => {root}/pbx-data
astdatadir => {datadir}
astdbdir => {root}/pbx-data
astrundir => {root}/pbx-data
astlogdir => {root}/pbx-data
astspooldir => {root}/pbx-data
""", PBX_UID)
    modules = list(MODULES)
    if (module_dir / "res_websocket_client.so").is_file():
        modules.insert(modules.index("res_ari"), "res_websocket_client")
    write(root / "pbx/modules.conf", "[modules]\nautoload=no\n" + "".join(f"require => {m}.so\n" for m in modules), PBX_UID)
    write(root / "pbx/logger.conf", "[logfiles]\nconsole => error,warning\n", PBX_UID)
    write(root / "pbx/stasis.conf", "[declined_message_types]\n", PBX_UID)
    for file in ("pjsip.conf", "websocket_client.conf", "rtp.conf", "sorcery.conf"):
        write(root / "pbx" / file, "[general]\n", PBX_UID)
    write(root / "pbx/http.conf", f"""[general]
enabled=yes
bindaddr=127.0.0.1
bindport=18088
tlsenable=yes
tlsbindaddr=127.0.0.1:{PORT}
tlscertfile={cert}
tlsprivatekey={key}
""", PBX_UID)
    write(root / "pbx/ari.conf", f"[general]\nenabled=yes\n[ci-ari]\ntype=user\nread_only=no\npassword={password}\n", PBX_UID)
    cfg = root / "conf/byok.config"
    write(cfg, f"""ARI_USER=ci-ari
ARI_PASSWORD={password}
UPSTREAM_HOST=127.0.0.1
UPSTREAM_PORT=15061
UPSTREAM_TLS_NAME=127.0.0.1
UPSTREAM_CERT_SHA256=ca-only
SITE_ORIGIN_LAN={ORIGIN}
SITE_ORIGIN_WG=https://other.invalid
ARI_BASE_URL=https://127.0.0.1:{PORT}
""", UID)
    launch = dict(user=UID, group=UID, extra_groups=[], stdin=subprocess.DEVNULL, start_new_session=True)
    dry = command(str(BIN), **launch, capture_output=True)
    require(dry.stdout.startswith(b"DRY RUN:"), "installed VGW did not dry-run")
    with ExitStack() as cleanup:
        astlog = cleanup.enter_context((root / "asterisk.log").open("wb"))
        vgwlog = cleanup.enter_context((root / "vgw.log").open("wb"))
        pbx = subprocess.Popen([ASTERISK, "-f", "-n", "-C", str(conf)], stdout=astlog, stderr=subprocess.STDOUT,
                               **{**launch, "user": PBX_UID, "group": PBX_UID})
        cleanup.callback(stop, pbx)
        try:
            wait_for(lambda: ari_get(tls, cert_der)[0] == 401, pbx)
            status, body = ari_get(tls, cert_der, authorization)
            require(status == 200 and json.loads(body) == [], "ARI did not start idle with authenticated TLS")
            vgw = subprocess.Popen([str(BIN), "--serve-byok", "--config", str(cfg), "--runtime-dir", str(root / "run"),
                                    "--state-dir", str(root / "state")], stdout=vgwlog, stderr=subprocess.STDOUT, **launch)
            cleanup.callback(stop, vgw)
            sock = root / "run/byok.sock"
            wait_for(sock.is_socket, vgw)
            meta = sock.lstat()
            require((meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) == (UID, UID, 0o600), "socket ownership mismatch")
            require(byok_post(sock, "https://other.invalid") == (403, b'{"reserved":false}'), "cross-origin request accepted")
            require(byok_post(sock, ORIGIN) == (201, b'{"reserved":true}'), "synthetic BYOK reservation failed")
            stop(vgw)
            require(vgw.returncode == 0 and not os.path.lexists(sock), "VGW did not retire the socket on stop")
            require((root / "state/calls.journal").read_bytes() == b"", "reservation started a call")
        except (OSError, ValueError, subprocess.SubprocessError):
            # Only synthetic runtime data exists here. Print counts/known
            # markers rather than raw upstream logs or anything in the fixture.
            print(f"Asterisk exited={pbx.poll() is not None}; logs: "
                  f"asterisk={(root / 'asterisk.log').stat().st_size} bytes, "
                  f"vgw={(root / 'vgw.log').stat().st_size} bytes", flush=True)
            raise


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("format", choices=("deb", "apk", "ipk"))
    a = cli.parse_args()
    # Package manager commands are allowed only in a dedicated Docker root,
    # with a loopback-only namespace and the real host never mounted in it.
    require(Path("/.dockerenv").is_file() and os.geteuid() == 0 and active_interfaces() == {"lo"},
            "Run in a disposable --network=none container")
    os.umask(0o077)

    def identities():
        return [hashlib.sha256(path.read_bytes()).digest() if path.exists() else None for path in IDENTITY_FILES]

    baseline = identities()
    install(a.format)
    require(identities() == baseline, "package installation changed a system identity file")
    command(ASTERISK, "-V")
    print(ssl.OPENSSL_VERSION, flush=True)
    # ARI and VGW both require a config file. Avoid leaving the synthetic
    # credentials, TLS key or logs in any writable Docker image layer.
    require(any(row.split()[4] == str(FIXTURE_FS) and " - tmpfs " in row
                for row in Path("/proc/self/mountinfo").read_text().splitlines()), "private tmpfs required")
    with tempfile.TemporaryDirectory(prefix="vgw-smoke-", dir=FIXTURE_FS) as temp:
        smoke(a.format, Path(temp))
    remove = {"deb": ["dpkg", "-r", "vgw"], "apk": ["apk", "--no-network", "del", "vgw"],
              "ipk": ["opkg", "remove", "vgw"]}
    command(*remove[a.format])
    require(not any(os.path.lexists(path) for path in (BIN, *DOCUMENTS)), "package removal left VGW files installed")
    require(identities() == baseline, "package removal changed a system identity file")
    print(f"VGW {a.format}: installation, pinned Asterisk ARI, non-root BYOK reservation, and cleanup passed")


if __name__ == "__main__":
    main()
