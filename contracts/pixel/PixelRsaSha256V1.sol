// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelDerV1} from "./PixelDerV1.sol";

/// @notice RSA PKCS#1 v1.5 SHA-256 certificate-signature verification.
/// Root keys are still selected by immutable certificate hash elsewhere.
library PixelRsaSha256V1 {
    error InvalidRsaKey();

    bytes constant DIGEST_INFO_PREFIX =
        hex"3031300d060960864801650304020105000420";

    function verify(bytes32 digest, bytes memory signature, bytes memory spkiKey)
        internal view returns (bool)
    {
        (bytes memory modulus, bytes memory exponent) = key(spkiKey);
        if (signature.length != modulus.length) return false;
        bytes memory input = abi.encodePacked(
            uint256(signature.length), uint256(exponent.length),
            uint256(modulus.length), signature, exponent, modulus);
        bytes memory encoded = new bytes(modulus.length);
        bool ok;
        assembly {
            ok := staticcall(gas(), 5, add(input, 0x20), mload(input),
                add(encoded, 0x20), mload(encoded))
            ok := and(ok, eq(returndatasize(), mload(encoded)))
        }
        if (!ok || encoded.length < DIGEST_INFO_PREFIX.length + 32 + 11
            || encoded[0] != 0 || encoded[1] != 0x01) return false;
        uint256 separator = encoded.length - DIGEST_INFO_PREFIX.length - 32 - 1;
        if (separator < 10 || encoded[separator] != 0) return false;
        for (uint256 i = 2; i < separator; i++)
            if (encoded[i] != 0xff) return false;
        for (uint256 i; i < DIGEST_INFO_PREFIX.length; i++)
            if (encoded[separator + 1 + i] != DIGEST_INFO_PREFIX[i]) return false;
        for (uint256 i; i < 32; i++)
            if (encoded[encoded.length - 32 + i] != digest[i]) return false;
        return true;
    }

    function key(bytes memory spkiKey)
        internal pure returns (bytes memory modulus, bytes memory exponent)
    {
        PixelDerV1.Tlv memory seq = PixelDerV1.exact(spkiKey, 0x30);
        PixelDerV1.Tlv memory n = PixelDerV1.child(spkiKey, seq, seq.start);
        PixelDerV1.Tlv memory e = PixelDerV1.child(spkiKey, seq, n.end);
        if (n.tag != 0x02 || e.tag != 0x02 || e.end != seq.end)
            revert InvalidRsaKey();
        modulus = _positive(spkiKey, n);
        exponent = _positive(spkiKey, e);
        if (modulus.length < 256 || modulus.length > 512
            || (uint8(modulus[modulus.length - 1]) & 0x01) != 0x01
            || exponent.length == 0 || exponent.length > 4
            || _uint(exponent) != 65537) revert InvalidRsaKey();
    }

    function _positive(bytes memory data, PixelDerV1.Tlv memory field)
        private pure returns (bytes memory out)
    {
        uint256 start = field.start;
        if (field.end == start) revert InvalidRsaKey();
        if (data[start] == 0) {
            if (start + 1 == field.end
                || (uint8(data[start + 1]) & 0x80) == 0)
                revert InvalidRsaKey();
            start++;
        } else if ((uint8(data[start]) & 0x80) != 0) {
            revert InvalidRsaKey();
        }
        out = PixelDerV1.slice(data, start, field.end);
    }

    function _uint(bytes memory data) private pure returns (uint256 value) {
        for (uint256 i; i < data.length; i++) value = (value << 8) | uint8(data[i]);
    }
}
