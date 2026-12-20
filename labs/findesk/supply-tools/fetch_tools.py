"""Project 06 tools image, fetched once while the image is built: the cosign binary (checked against its published SHA-256) and
two real wheels (idna, h11, checked against pinned hashes) for the lab's local package index. At run time nothing is downloaded."""
import hashlib
import os
import pathlib
import platform
import stat
import subprocess
import sys
import urllib.request

COSIGN = "v3.1.7"
SHA256 = {"amd64": "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe",
          "arm64": "c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977"}
arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
url = f"https://github.com/sigstore/cosign/releases/download/{COSIGN}/cosign-linux-{arch}"
data = urllib.request.urlopen(url).read()
digest = hashlib.sha256(data).hexdigest()
if digest != SHA256[arch]:
    sys.exit(f"cosign {COSIGN} binary changed: sha256 {digest}, expected {SHA256[arch]}")
target = pathlib.Path("/usr/local/bin/cosign")
target.write_bytes(data)
target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
subprocess.run([sys.executable, "-m", "pip", "download", "--no-deps", "--only-binary", ":all:", "--require-hashes", "-d", "/opt/wheelhouse",
                "-r", "/tmp/wheels.txt"], check=True)
print("cosign", COSIGN, "and the lab wheelhouse are in place")
