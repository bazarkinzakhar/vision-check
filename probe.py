import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit


def validate(cfg):
    url = urlsplit(cfg["url"])
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.query
        or url.fragment
    ):
        raise ValueError("use a dedicated HTTPS endpoint")
    if type(cfg["socks"]) is not int or not 1 <= cfg["socks"] <= 65535:
        raise ValueError("bad local port")
    for mode in ("direct", "tunnel"):
        if not re.fullmatch("[0-9a-f]{64}", cfg[mode]):
            raise ValueError("expected sha256")
    if cfg["direct"] == cfg["tunnel"]:
        raise ValueError("canary must distinguish both exits")


def probe(cfg, mode):
    args = [
        "curl",
        "-q",
        "--silent",
        "--max-time",
        "6",
        "--connect-timeout",
        "3",
        "--max-filesize",
        "4096",
        "--proto",
        "=https",
    ]
    if mode == "direct":
        args += ["--noproxy", "*"]
    else:
        args += ["--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{cfg['socks']}"]
    if cfg.get("ca"):
        args += ["--cacert", cfg["ca"]]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "body")
        p = subprocess.run(
            args
            + [
                "--output",
                path,
                "--write-out",
                "%{http_code} %{time_appconnect} %{time_total}",
                cfg["url"],
            ],
            capture_output=True,
            text=True,
            timeout=9,
        )
        code, ready, total = p.stdout.split()
        match = (
            p.returncode == 0
            and code == "200"
            and path.is_file()
            and hashlib.sha256(path.read_bytes()).hexdigest() == cfg[mode]
        )
    return {
        "ok": int(match),
        "curl_exit": p.returncode,
        "http_code": int(code),
        "tls_ready_seconds": float(ready),
        "duration_seconds": float(total),
    }


def publish(path, results):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as out:
        labels = {
            "ok": "Whether status and expected body match.",
            "curl_exit": "Exit code of curl.",
            "http_code": "HTTP status or zero on transport failure.",
            "tls_ready_seconds": "Time through TLS handshake including connection setup.",
            "duration_seconds": "Total request duration.",
        }
        for field in next(iter(results.values())):
            name = "vless_canary_" + field
            out.write(f"# HELP {name} {labels[field]}\n# TYPE {name} gauge\n")
            for mode, values in results.items():
                out.write(f'{name}{{path="{mode}"}} {values[field]}\n')
        out.write(
            "# HELP vless_canary_run_timestamp_seconds Unix time of the last check.\n"
        )
        out.write("# TYPE vless_canary_run_timestamp_seconds gauge\n")
        out.write(f"vless_canary_run_timestamp_seconds {int(time.time())}\n")
        os.fchmod(out.fileno(), 0o644)
    os.replace(out.name, path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    parser.add_argument("textfile", type=Path)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text())
    validate(cfg)
    results = {mode: probe(cfg, mode) for mode in ("direct", "tunnel")}
    publish(args.textfile, results)
    print(json.dumps(results))
    return int(any(not row["ok"] for row in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
