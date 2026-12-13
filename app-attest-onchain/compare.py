"""compare.py MINE RELEASE_ZIP: does my build match the release under CDRegistry's rule? No Apple account needed.

MINE is an executable or a .app. Always compared, from the files' own bytes (so an unsigned or ad hoc build
compares with the notarized release): code limit, sha256 of every code page after page 0, and page 0 with the
three signature-size fields masked. When MINE is a signed .app with a provisioning profile (your own re-sign),
also the CodeDirectory header fields, the entitlements minus identity values, and the Info.plist and
CodeResources templates. Exit status 0 only if every compared field matches."""
import hashlib, plistlib, struct, sys, tempfile, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
from cd_args import args

IDENTITY = {b"application-identifier", b"com.apple.application-identifier", b"com.apple.developer.team-identifier", b"keychain-access-groups"}


def code(b):
    ncmds, off, page0 = struct.unpack_from("<I", b, 16)[0], 32, bytearray(b[:16384])
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", page0, off)
        if cmd == 0x19 and page0[off + 8:off + 24] == b"__LINKEDIT".ljust(16, b"\0"): page0[off + 32:off + 40] = page0[off + 48:off + 56] = bytes(8)
        if cmd == 0x1d: limit = struct.unpack_from("<I", page0, off + 8)[0]; page0[off + 12:off + 16] = bytes(4)
        off += sz
    pages = b"".join(hashlib.sha256(b[i:min(i + 16384, limit)]).digest() for i in range(16384, limit, 16384))
    return {"codeLimit": limit, "codePages": hashlib.sha256(pages).hexdigest(), "maskedPage0": hashlib.sha256(page0).hexdigest()}


def der(b, i):
    tag, n, i = b[i], b[i + 1], i + 2
    if n & 0x80: n, i = int.from_bytes(b[i:i + (n & 0x7f)], "big"), i + (n & 0x7f)
    return tag, i, i + n


def shape(ent):
    _, i, end = der(ent, 0)
    _, _, i = der(ent, i)
    _, i, end = der(ent, i)
    out = []
    while i < end:
        _, p, pend = der(ent, i)
        _, k, kend = der(ent, p)
        out.append((ent[k:kend], None if ent[k:kend] in IDENTITY else ent[kend:pend]))
        i = pend
    return hashlib.sha256(repr(out).encode()).hexdigest()


def signed(app):
    a = {k: bytes.fromhex(v[2:]) if isinstance(v, str) and v.startswith("0x") else v for k, v in args(app).items()}
    cd = a["cd"]
    v = struct.unpack_from(">I", cd, 8)[0]
    return {"cdHeader": hashlib.sha256(cd[8:16] + cd[0x24:0x30] + cd[0x34:0x60 if v >= 0x20500 else 0x58]).hexdigest(),
            "entitlementShape": shape(a["ent"]),
            "infoPlistTemplate": hashlib.sha256(a["infoPrefix"] + b"|" + a["infoSuffix"]).hexdigest(),
            "codeResourcesTemplate": hashlib.sha256(a["resPrefix"] + b"|" + a["resSuffix"]).hexdigest()}


def executable(app):
    return app / "Contents" / "MacOS" / plistlib.loads((app / "Contents" / "Info.plist").read_bytes())["CFBundleExecutable"]


def main(mine, release_zip):
    mine = Path(mine)
    with tempfile.TemporaryDirectory() as t:
        zipfile.ZipFile(release_zip).extractall(t)
        rel = next(Path(t).glob("*.app"))
        theirs = {**code(executable(rel).read_bytes()), **signed(rel)}
    full = mine.suffix == ".app" and (mine / "Contents" / "embedded.provisionprofile").exists()
    ours = code((executable(mine) if mine.suffix == ".app" else mine).read_bytes()) | (signed(mine) if full else {})
    ok = True
    for k, v in ours.items():
        ok &= v == theirs[k]
        print(f"{'match   ' if v == theirs[k] else 'DIFFERS '} {k:22} mine {v}  release {theirs[k]}")
    if not full: print("signature fields not compared: MINE is not a signed .app with a provisioning profile")
    print("MATCH" if ok else "MISMATCH")
    return ok


if __name__ == "__main__":
    sys.exit(0 if main(*sys.argv[1:]) else 1)
