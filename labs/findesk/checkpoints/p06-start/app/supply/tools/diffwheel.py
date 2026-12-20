#!/usr/bin/env python3
"""Show what differs inside two wheels: python tools/diffwheel.py A.whl B.whl"""
import difflib
import sys
import zipfile

a, b = (zipfile.ZipFile(p) for p in sys.argv[1:3])
for name in sorted(set(a.namelist()) | set(b.namelist())):
    x = a.read(name).decode().splitlines() if name in a.namelist() else []
    y = b.read(name).decode().splitlines() if name in b.namelist() else []
    if x != y:
        print(*difflib.unified_diff(x, y, f"{sys.argv[1]}:{name}", f"{sys.argv[2]}:{name}", lineterm=""), sep="\n")
if all(a.read(n) == b.read(n) for n in a.namelist() if n in b.namelist()) and a.namelist() == b.namelist():
    print("no difference inside the two wheels")
