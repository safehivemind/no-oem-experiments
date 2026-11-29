"""Signer-neutral code equivalence for thin arm64 Mach-O App Attest probes.

Two builds of the *same* compiled executable signed under different Apple
identities differ, in the hashed code region [0, codeLimit), only in the
signature-container size fields recorded in the load commands:
  - LC_CODE_SIGNATURE.datasize
  - the __LINKEDIT LC_SEGMENT_64 vmsize/filesize (they include the signature)
Those are legitimately identity-derived (a longer entitlement -> a larger
signature). We zero exactly those fields and require every other byte of the
code region to be identical. We do NOT normalize LC_UUID or anything else, so an
independent recompile (different UUID / layout) is correctly NOT equivalent --
that stronger claim needs reproducible builds, out of scope here.
"""
import struct

LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1d


def _fields(binary):
    """Return (code_limit, [(offset,width), ...]) of size fields to zero."""
    if struct.unpack_from('<I', binary, 0)[0] != 0xfeedfacf:
        raise ValueError('expected thin 64-bit Mach-O')
    ncmds = struct.unpack_from('<I', binary, 16)[0]
    off, code_limit, zero = 32, None, []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', binary, off)
        if size < 8 or off + size > len(binary):
            raise ValueError('bad load command')
        if cmd == LC_SEGMENT_64 and binary[off + 8:off + 24].rstrip(b'\0') == b'__LINKEDIT':
            zero += [(off + 32, 8), (off + 48, 8)]           # vmsize, filesize
        elif cmd == LC_CODE_SIGNATURE:
            code_limit = struct.unpack_from('<I', binary, off + 8)[0]  # dataoff
            zero.append((off + 12, 4))                        # datasize
        off += size
    if code_limit is None:
        raise ValueError('unsigned Mach-O (no LC_CODE_SIGNATURE)')
    return code_limit, zero


def normalized_code_region(binary):
    """Bytes [0, codeLimit) with only the signature-size fields zeroed."""
    code_limit, zero = _fields(binary)
    region = bytearray(binary[:code_limit])
    for offset, width in zero:
        if offset + width <= code_limit:
            region[offset:offset + width] = b'\0' * width
    return bytes(region)


def code_equivalent(candidate, approved):
    """True iff the two signed executables carry byte-identical code, ignoring
    only the signature-container size fields."""
    return normalized_code_region(candidate) == normalized_code_region(approved)
