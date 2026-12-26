#!/usr/bin/env python3
"""Explicit isolated Compose smoke: build, TLS ARI, local call, reservation, shutdown.

Run only on a disposable rootful Linux Docker runner. All credentials are
synthetic, generated in private tmpfs; no live provider call is attempted.
"""

import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
VGW_UID = 24680
PBX_UID = 24681
ORIGIN = "https://voice.invalid"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def command(*args, env=None, capture=False, input=None, timeout=30):
    return subprocess.run(args, check=True, env=env, input=input, text=True,
                          capture_output=capture, timeout=timeout).stdout


def fixture(root):
    dirs = {name: root / name for name in ("pbx", "pbx-state", "config", "runtime", "state")}
    for path in dirs.values():
        path.mkdir(mode=0o700)
    for source in (ROOT / "config/asterisk").glob("*.conf"):
        shutil.copyfile(source, dirs["pbx"] / source.name)
    password = secrets.token_hex(18)
    (dirs["pbx"] / "ari.conf").write_text(
        (ROOT / "config/asterisk/ari.conf.example").read_text().replace(
            "REPLACE_WITH_ARIBACKEND_PASSWORD", password))
    # A local call proves that the built Asterisk can actually originate,
    # answer and tear down channels. It never uses the provider or an ATA.
    with (dirs["pbx"] / "extensions.conf").open("a") as dialplan:
        dialplan.write("\n[compose-smoke]\nexten => 600,1,Answer()\n same => n,Wait(10)\n"
                       " same => n,Hangup()\nexten => 601,1,Wait(10)\n same => n,Hangup()\n")
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=VGW Compose CI",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1",
                    "-keyout", str(dirs["pbx"] / "ari.key"), "-out", str(dirs["pbx"] / "ari.crt")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    shutil.copyfile(dirs["pbx"] / "ari.crt", dirs["config"] / "ari-peer.pem")
    (dirs["config"] / "byok.config").write_text(
        (ROOT / "config/byok.config.example").read_text().replace(
            "REPLACE_WITH_ARIBACKEND_PASSWORD", password).replace("provider.invalid", "127.0.0.1"))
    for name, path in dirs.items():
        uid = PBX_UID if name.startswith("pbx") else VGW_UID
        for item in path.iterdir():
            item.chmod(0o600)
            os.chown(item, uid, uid)
        os.chown(path, uid, uid)
        path.chmod(0o700)
    return dirs


def byok_post(path, origin):
    body = json.dumps({"identity": "synthetic", "password": "synthetic-only", "destination": "1234",
                       "nonce": secrets.token_hex(16)}, separators=(",", ":")).encode("ascii")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(str(path))
        headers = (f"POST /cgi-bin/vgw HTTP/1.1\r\nHost: voice.invalid\r\nOrigin: {origin}\r\n"
                   "Content-Type: application/json\r\nX-VGW-Client: softphone-v1\r\n"
                   f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        client.sendall(headers.encode("ascii") + body)
        response = http.client.HTTPResponse(client)
        try:
            response.begin()
            return response.status, response.read(128)
        finally:
            response.close()


# Execute inside the Asterisk container. ARI stays on loopback; credentials
# are read from the generated protected fixture, never passed in argv.
ARI_PROBE = r'''
import base64, configparser, http.client, json, ssl, time, urllib.parse
config = configparser.ConfigParser()
config.read('/etc/asterisk/ari.conf')
auth = 'Basic ' + base64.b64encode(('vgw-control:' + config['vgw-control']['password']).encode()).decode()
tls = ssl.create_default_context(cafile='/etc/asterisk/ari.crt')
def request(method, path, authenticated=True):
    c = http.client.HTTPSConnection('127.0.0.1', 8089, timeout=2, context=tls)
    try:
        c.request(method, path, headers={'Authorization': auth} if authenticated else {})
        r = c.getresponse()
        return r.status, r.read(65536)
    finally:
        c.close()
assert request('GET', '/ari/channels', False)[0] == 401, 'unauthenticated ARI request accepted'
status, body = request('GET', '/ari/applications/eventphone-vgw-browser')
assert status == 200 and json.loads(body)['name'] == 'eventphone-vgw-browser', 'VGW Stasis subscription missing'
status, body = request('GET', '/ari/channels')
assert status == 200 and json.loads(body) == [], 'Asterisk not idle'
params = urllib.parse.urlencode(dict(endpoint='Local/600@compose-smoke/n', extension='601',
                                    context='compose-smoke', priority=1, timeout=5))
status, body = request('POST', '/ari/channels?' + params)
assert status in (200, 201), 'local call originate failed'
channel = json.loads(body)['id']
path = '/ari/channels/' + urllib.parse.quote(channel, safe='')
try:
    for _ in range(25):
        status, body = request('GET', path)
        if status == 200 and json.loads(body)['state'] == 'Up':
            break
        time.sleep(0.2)
    else:
        raise AssertionError('local call never answered')
finally:
    assert request('DELETE', path)[0] in (204, 404), 'local hangup failed'
for _ in range(25):
    status, body = request('GET', '/ari/channels')
    if status == 200 and json.loads(body) == []:
        break
    time.sleep(0.2)
else:
    raise AssertionError('local call left channels behind')
print('Authenticated ARI, VGW Stasis subscription, local call answer and hangup passed')
'''


def smoke(root):
    dirs = fixture(root)
    project = "vgw-ci-" + secrets.token_hex(6)
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
           "ASTERISK_UID": str(PBX_UID), "ASTERISK_GID": str(PBX_UID),
           "VGW_UID": str(VGW_UID), "VGW_GID": str(VGW_UID),
           "ASTERISK_CONFIG_DIR": str(dirs["pbx"]), "ASTERISK_STATE_DIR": str(dirs["pbx-state"]),
           "VGW_CONFIG_DIR": str(dirs["config"]), "VGW_RUNTIME_DIR": str(dirs["runtime"]),
           "VGW_STATE_DIR": str(dirs["state"])}
    docker = ["docker", "--context", "default"]
    compose = [*docker, "compose", "--project-name", project, "--env-file", "/dev/null",
               "-f", str(ROOT / "compose.yaml"), "-f", str(ROOT / "tests/compose.ci.yaml")]

    def dc(*args, **kwargs):
        return command(*compose, *args, env=env, **kwargs)

    def inspect(service):
        cid = dc("ps", "--all", "-q", service, capture=True).strip()
        require(bool(cid) and "\n" not in cid, "expected one Compose container")
        return json.loads(command(*docker, "inspect", cid, env=env, capture=True))[0]

    try:
        dc("config", "--quiet")
        dc("build", "--pull", timeout=2100)
        dc("up", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "90", timeout=120)
        pbx, vgw = inspect("asterisk"), inspect("vgw")
        for info, uid in ((pbx, PBX_UID), (vgw, VGW_UID)):
            require(info["State"]["Health"]["Status"] == "healthy", "container did not become healthy")
            require(info["Config"]["User"] == f"{uid}:{uid}", "unexpected service identity")
            require(info["HostConfig"]["ReadonlyRootfs"], "service root filesystem is writable")
            require(not info["HostConfig"]["PortBindings"], "unexpected published port")
        require(vgw["HostConfig"]["NetworkMode"] == "container:" + pbx["Id"], "VGW does not share PBX loopback")
        networks = list(pbx["NetworkSettings"]["Networks"])
        require(len(networks) == 1, "unexpected PBX networks")
        network = json.loads(command(*docker, "network", "inspect", networks[0], env=env, capture=True))[0]
        require(network["Internal"], "smoke runtime must have no external network")
        dc("exec", "-T", "vgw", "test", "!", "-e", "/usr/local/bin/local-ari-lab")
        dc("exec", "-T", "asterisk", "python3", "-", input=ARI_PROBE, timeout=30)
        sock = dirs["runtime"] / "byok.sock"
        meta = sock.lstat()
        require(stat.S_ISSOCK(meta.st_mode) and (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode))
                == (VGW_UID, VGW_UID, 0o600), "BYOK socket ownership mismatch")
        require(byok_post(sock, "https://not-allowed.invalid") == (403, b'{"reserved":false}'),
                "foreign origin accepted")
        require(byok_post(sock, ORIGIN) == (201, b'{"reserved":true}'), "synthetic BYOK reservation failed")
        dc("stop", "vgw", timeout=45)
        require(inspect("vgw")["State"]["ExitCode"] == 0 and not os.path.lexists(sock), "VGW stop left a stale socket")
        require((dirs["state"] / "calls.journal").read_bytes() == b"", "reservation started a provider call")
        print("Compose build, isolated network, TLS ARI, local call, BYOK reservation and clean stop passed", flush=True)
    finally:
        dc("down", "--volumes", "--rmi", "local", timeout=90)


if __name__ == "__main__":
    require(os.geteuid() == 0 and Path("/dev/shm").is_dir(), "run on a disposable rootful Linux runner with /dev/shm")
    require(any(r.split()[4] == "/dev/shm" and " - tmpfs " in r for r in Path("/proc/self/mountinfo").read_text().splitlines()),
            "private tmpfs fixture required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="vgw-compose-", dir="/dev/shm") as temp:
        smoke(Path(temp))
