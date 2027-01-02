#!/usr/bin/env python3
"""Crea il file .apk (APKG 2.0): python3 build.py"""
import io, json, os, struct, sys, tarfile, zipfile, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from version import __version__
def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
def icon(size):
    u = size / 90
    rows = b""
    for y in range(size):
        rows += b"\0"
        for x in range(size):
            X, Y = x / u, y / u
            bay = 12 <= X < 78 and any(a <= Y < a + 18 for a in (12, 36, 60))
            led = bay and 64 <= X < 72 and (Y - 12) % 24 in range(5, 13)
            rows += bytes((69,199,144,255) if led else (232,238,243,255) if bay else (30,40,50,255))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB",size,size,8,6,0,0,0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")
open("CONTROL/icon.png", "wb").write(icon(90))
open("icon-256x256.png", "wb").write(icon(256))  # per il portale sviluppatori App Central
def fix(i):
    i.uid = i.gid = 0; i.uname = i.gname = "root"
    i.mode = 0o755 if i.isdir() or i.name.endswith((".sh", "server.py")) else 0o644
    return i
def tar(*items):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for src, name in items: t.add(src, name, filter=fix)
    return b.getvalue()
g = json.load(open("CONTROL/config.json"))["general"]
assert g["version"] == __version__, f'version.py ({__version__}) != config.json ({g["version"]})'
src = open("app/server.py", encoding="utf-8").read()
assert f'VERSION = "{__version__}"' in src, f'server.py VERSION != version.py ({__version__})'
out = f'{g["package"]}_{g["version"]}_{g["architecture"]}.apk'
with zipfile.ZipFile(out, "w") as z:
    z.writestr("apkg-version", "2.0\n")
    z.writestr("control.tar.gz", tar(*[("CONTROL/" + f, f) for f in ("config.json","icon.png","description.txt","changelog.txt","start-stop.sh")]))
    z.writestr("data.tar.gz", tar(("app", "app")))
print(out)
