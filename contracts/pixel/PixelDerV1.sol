// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/// @notice Bounded, canonical DER walker used by the Pixel X.509 verifier.
/// It rejects BER lengths, nonminimal high tags, overlong lengths and values
/// that extend beyond their parent. Callers still enforce each field's schema.
library PixelDerV1 {
    error InvalidDer();

    struct Tlv {
        uint32 tag;
        uint256 start;
        uint256 end;
    }

    function read(bytes memory data, uint256 offset, uint256 parentEnd)
        internal pure returns (Tlv memory value)
    {
        if (parentEnd > data.length || offset >= parentEnd) revert InvalidDer();
        uint8 first = uint8(data[offset++]);
        uint32 tag = first;
        if ((first & 0x1f) == 0x1f) {
            uint8 part;
            uint256 count;
            do {
                if (offset >= parentEnd || count == 3) revert InvalidDer();
                part = uint8(data[offset++]);
                if (count == 0 && (part & 0x7f) == 0) revert InvalidDer();
                tag = (tag << 8) | part;
                count++;
            } while ((part & 0x80) != 0);
            if (count == 1 && (part & 0x7f) < 31) revert InvalidDer();
        }
        if (offset >= parentEnd) revert InvalidDer();
        uint8 firstLength = uint8(data[offset++]);
        uint256 length;
        if (firstLength < 0x80) {
            length = firstLength;
        } else {
            uint256 n = firstLength & 0x7f;
            if (n == 0 || n > 4 || n > parentEnd - offset
                || data[offset] == 0) revert InvalidDer();
            for (uint256 i; i < n; i++) length = (length << 8) | uint8(data[offset++]);
            if (length < 128 || (n > 1 && length < (uint256(1) << (8 * (n - 1)))))
                revert InvalidDer();
        }
        if (length > parentEnd - offset) revert InvalidDer();
        value = Tlv(tag, offset, offset + length);
    }

    function child(bytes memory data, Tlv memory parent, uint256 offset)
        internal pure returns (Tlv memory value)
    {
        if (offset < parent.start || offset >= parent.end) revert InvalidDer();
        return read(data, offset, parent.end);
    }

    function exact(bytes memory data, uint32 tag) internal pure returns (Tlv memory value) {
        value = read(data, 0, data.length);
        if (value.tag != tag || value.end != data.length) revert InvalidDer();
    }

    function slice(bytes memory data, uint256 start, uint256 end)
        internal pure returns (bytes memory out)
    {
        if (end < start || end > data.length) revert InvalidDer();
        out = new bytes(end - start);
        for (uint256 i; i < out.length; i++) out[i] = data[start + i];
    }
}
