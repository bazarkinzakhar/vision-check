import hashlib
import os
import platform
import subprocess
import tempfile
import zipfile
from pathlib import Path

VERSION = "25.6.8"
SHA256 = {
    "linux-64": "51bcd3304fdbd64b58048b056da005fbaa6c83577fc351cae34024760e111e4b",
    "linux-arm64-v8a": "ca404752f27176cdaaddf929ec65a96cf18cceba403d6d97a66cdac48ef84dfe",
    "macos-64": "9e0e06914616700fc371cfb4f1978d697d943fc533e6e42dcfd498b5cde65fcd",
    "macos-arm64-v8a": "c0b4a420073a6e969c47f5ec843b0162db9eb85f37cb3f49ba905d8ae722a8d4",
}


def main():
    system = {"Linux": "linux", "Darwin": "macos"}.get(platform.system())
    arch = {"x86_64": "64", "aarch64": "arm64-v8a", "arm64": "arm64-v8a"}.get(
        platform.machine()
    )
    suffix = f"{system}-{arch}"
    if suffix not in SHA256:
        raise SystemExit("unsupported platform")
    url = f"https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-{suffix}.zip"
    target = Path(".bin/xray")
    target.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        archive = Path(tmp, "release.zip")
        subprocess.run(
            [
                "curl",
                "--proto",
                "=https",
                "-fsSL",
                "--max-time",
                "120",
                "--retry",
                "2",
                "-o",
                archive,
                url,
            ],
            check=True,
        )
        if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256[suffix]:
            raise SystemExit("unexpected sha256")
        binary = Path(tmp, "xray")
        with zipfile.ZipFile(archive) as release:
            binary.write_bytes(release.read("xray"))
        binary.chmod(0o700)
        os.replace(binary, target)


if __name__ == "__main__":
    main()
