import argparse
import contextlib
import hashlib
import http.server
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from fetch import VERSION

ROOT = Path(__file__).resolve().parent
XRAY = os.getenv("XRAY", str(ROOT / ".bin/xray"))
LOOP = "127.0.0.1"
DATA = bytes(range(256)) * 1024
DIGEST = hashlib.sha256(DATA).digest()


def identity():
    lines = subprocess.check_output([XRAY, "x25519"], text=True).splitlines()
    keys = dict(line.split(": ", 1) for line in lines)
    return dict(
        id=str(uuid.uuid4()),
        public=keys["Public key"],
        private=keys["Private key"],
        sid=secrets.token_hex(8),
    )


def fill(value, settings):
    if isinstance(value, dict):
        return {key: fill(item, settings) for key, item in value.items()}
    if isinstance(value, list):
        return [fill(item, settings) for item in value]
    if isinstance(value, str):
        if re.fullmatch(r"@\w+@", value):
            return settings[value[1:-1]]
        return re.sub(r"@(\w+)@", lambda m: str(settings[m[1]]), value)
    return value


def render(role, settings):
    return fill(json.loads((ROOT / "conf" / f"{role}.json").read_text()), settings)


def write_config(folder, role, settings, name=None):
    path = folder / f"{name or role}.json"
    with path.open("x") as f:
        json.dump(render(role, settings), f, indent=2)
        f.write("\n")
    subprocess.run(
        [XRAY, "run", "-test", "-c", path], stdout=subprocess.DEVNULL, check=True
    )
    return path


def certificate(folder):
    key, cert = folder / "test.key", folder / "test.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=edge.lab.test",
            "-addext",
            "subjectAltName=DNS:edge.lab.test,DNS:status.lab.test,DNS:other.lab.test",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        stderr=subprocess.PIPE,
    )
    return cert, key


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests += 1
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        self.wfile.write(DATA)


class Target(Handler):
    def handle(self):
        try:
            self.request.do_handshake()
        except (ssl.SSLError, ConnectionError, TimeoutError):
            return


class Endpoint(http.server.ThreadingHTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        self.accepted += 1
        sock.settimeout(4)
        return self.context.wrap_socket(
            sock, server_side=True, do_handshake_on_connect=False
        ), addr


@contextlib.contextmanager
def endpoint(pair, alpn, handler=Handler):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(*pair)
    ctx.set_alpn_protocols(alpn)
    with Endpoint((LOOP, 0), handler) as server:
        server.accepted = 0
        server.requests = 0
        server.context = ctx
        worker = threading.Thread(
            target=server.serve_forever, args=(0.05,), daemon=True
        )
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def ports(n):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(n)]
        for sock in sockets:
            sock.bind((LOOP, 0))
        return [sock.getsockname()[1] for sock in sockets]


@contextlib.contextmanager
def running(config, port):
    with subprocess.Popen(
        [XRAY, "run", "-c", config], stdout=subprocess.DEVNULL
    ) as process:
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f"{config.name} exited")
                try:
                    with socket.create_connection((LOOP, port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.025)
            else:
                raise TimeoutError(config.name)
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()


def check(
    label, cert, socks, origin, target, host="status.lab.test", port=443, allow=True
):
    before = origin.requests
    opened = target.accepted
    start = time.monotonic()
    p = subprocess.run(
        [
            "curl",
            "-q",
            "--silent",
            "--fail",
            "--max-time",
            "3",
            "--noproxy",
            "",
            "--proxy",
            f"socks5h://{LOOP}:{socks}",
            "--cacert",
            cert,
            "--tlsv1.3",
            f"https://{host}:{port}/health",
        ],
        capture_output=True,
        timeout=5,
    )
    elapsed = time.monotonic() - start
    delta = origin.requests - before
    if allow:
        ok = (
            p.returncode == 0
            and delta == 1
            and hashlib.sha256(p.stdout).digest() == DIGEST
        )
    else:
        ok = p.returncode in (35, 52, 55, 56) and delta == 0 and not p.stdout
    handshakes = target.accepted - opened
    ok = ok and handshakes > 0
    print(
        json.dumps(
            dict(
                target_tcp=handshakes,
                case=label,
                ok=ok,
                curl=p.returncode,
                bytes=len(p.stdout),
                origin_hits=delta,
                ms=round(elapsed * 1000, 1),
            )
        ),
        flush=True,
    )
    if not ok:
        raise RuntimeError(label)
    return elapsed


def run(folder, count):
    pair = certificate(folder)
    with (
        endpoint(pair, ["h2", "http/1.1"], Target) as target,
        endpoint(pair, ["http/1.1"]) as origin,
    ):
        relay, socks, wrong = ports(3)
        settings = dict(
            identity(),
            relay=relay,
            socks=socks,
            origin=origin.server_port,
            target=target.server_port,
        )
        server = write_config(folder, "server", settings)
        client = write_config(folder, "client", settings)
        invalid = write_config(
            folder,
            "client",
            dict(settings, id=str(uuid.uuid4()), socks=wrong),
            "unknown",
        )
        with running(server, relay), running(client, socks), running(invalid, wrong):
            samples = [
                check("tls13", pair[0], socks, origin, target) for _ in range(count)
            ]
            check("unknown_uuid", pair[0], wrong, origin, target, allow=False)
            check(
                "other_host",
                pair[0],
                socks,
                origin,
                target,
                host="other.lab.test",
                allow=False,
            )
            check("other_port", pair[0], socks, origin, target, port=8443, allow=False)
            check("recovery", pair[0], socks, origin, target)
            return samples


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--render", type=Path)
    parser.add_argument("--count", type=int, default=2)
    args = parser.parse_args()
    if not 1 <= args.count <= 100:
        parser.error("--count must be 1..100")
    if subprocess.check_output([XRAY, "version"], text=True).split()[1] != VERSION:
        parser.error(f"need Xray {VERSION}")
    if args.render:
        args.render.mkdir(mode=0o700, parents=True)
        opts = dict(identity(), relay=19443, socks=11080, target=18443, origin=17443)
        for role in ("server", "client"):
            print(write_config(args.render, role, opts))
    else:
        with tempfile.TemporaryDirectory() as work:
            run(Path(work), args.count)


if __name__ == "__main__":
    main()
