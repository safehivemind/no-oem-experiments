"""Signed .app -> CDRegistry.setBuild/registerBuild arguments (JSON on stdout).

cd, page0, ent come from the executable; the seal splits Info.plist around the bundle ID and
CodeResources around base64(sha256(embedded.provisionprofile)). Each must occur exactly once."""
import base64, hashlib, json, plistlib, struct, sys
from pathlib import Path


def macho(b):
    assert struct.unpack_from("<II", b) == (0xfeedfacf, 0x0100000c), "need a thin arm64 Mach-O"
    ncmds, off = struct.unpack_from("<I", b, 16)[0], 32
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", b, off)
        if cmd == 0x1d: dataoff, datasize = struct.unpack_from("<II", b, off + 8)
        off += sz
    sb = b[dataoff:dataoff + datasize]
    blobs = {}
    for i in range(struct.unpack_from(">I", sb, 8)[0]):
        t, o = struct.unpack_from(">II", sb, 12 + 8 * i)
        blobs.setdefault(t, sb[o:o + struct.unpack_from(">I", sb, o + 4)[0]])
    ent = next(x[8:] for x in blobs.values() if x[:4] == b"\xfa\xde\x71\x72")
    return blobs[0], b[:16384], ent


def split(data, hole):
    assert data.count(hole) == 1, f"{hole!r} must occur exactly once"
    i = data.index(hole)
    return data[:i], data[i + len(hole):]


def args(app):
    c = Path(app) / "Contents"
    info = (c / "Info.plist").read_bytes()
    bundle = plistlib.loads(info)["CFBundleIdentifier"]
    cd, page0, ent = macho((c / "MacOS" / plistlib.loads(info)["CFBundleExecutable"]).read_bytes())
    profile = hashlib.sha256((c / "embedded.provisionprofile").read_bytes()).digest()
    ip, isuf = split(info, bundle.encode())
    rp, rsuf = split((c / "_CodeSignature" / "CodeResources").read_bytes(), base64.b64encode(profile))
    h = lambda d: "0x" + d.hex()
    return {"cdhash": h(hashlib.sha256(cd).digest()), "cd": h(cd), "page0": h(page0), "ent": h(ent),
            "infoPrefix": h(ip), "bundleId": bundle, "infoSuffix": h(isuf),
            "resPrefix": h(rp), "profileHash": h(profile), "resSuffix": h(rsuf)}


if __name__ == "__main__":
    json.dump(args(sys.argv[1]), sys.stdout, indent=1)
