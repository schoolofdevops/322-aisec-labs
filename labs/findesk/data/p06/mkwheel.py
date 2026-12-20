#!/usr/bin/env python3
"""Build the lab-only wheel findesk-textutils with the standard library, the same bytes every time.

  python mkwheel.py OUT_DIR                       the genuine wheel
  python mkwheel.py OUT_DIR --lookalike MARKER    a wheel with the same name and version whose only change is one added line:
                                                  the package prints MARKER when it is imported (a harmless stand-in for a payload)
  python mkwheel.py OUT_DIR --version 1.0.1       another version (used by the reviewed-update scenarios)

A wheel is a zip file with a fixed layout. Fixed timestamps and a sorted file list make the build reproducible, so the
genuine wheel has the same hash on every machine.
"""
import argparse
import base64
import hashlib
import pathlib
import zipfile

SRC = pathlib.Path(__file__).parent / "textutils" / "findesk_textutils" / "__init__.py"
STAMP = (2020, 1, 1, 0, 0, 0)


def record_hash(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def build(out_dir, version="1.0.0", lookalike=None):
    code = SRC.read_text().replace('__version__ = "1.0.0"', f'__version__ = "{version}"')
    if lookalike:
        code += f'\nprint("findesk-textutils: look-alike build, marker {lookalike}")\n'
    dist = f"findesk_textutils-{version}.dist-info"
    files = {
        "findesk_textutils/__init__.py": code.encode(),
        f"{dist}/METADATA": (f"Metadata-Version: 2.1\nName: findesk-textutils\nVersion: {version}\n"
                             "Summary: Small text helpers for FinDesk (lab-only package)\nAuthor: FinDesk lab\n").encode(),
        f"{dist}/WHEEL": b"Wheel-Version: 1.0\nGenerator: findesk-mkwheel\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    rows = [f"{name},{record_hash(data)},{len(data)}" for name, data in sorted(files.items())]
    files[f"{dist}/RECORD"] = ("\n".join(rows) + f"\n{dist}/RECORD,,\n").encode()
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"findesk_textutils-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, STAMP)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_STORED
            z.writestr(info, data)
    return path


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--version", default="1.0.0")
    ap.add_argument("--lookalike", metavar="MARKER")
    a = ap.parse_args()
    print(build(a.out_dir, a.version, a.lookalike))
