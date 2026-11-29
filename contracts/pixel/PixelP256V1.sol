// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelDerV1} from "./PixelDerV1.sol";

/// @notice Strict ECDSA DER decoding and RIP-7212 signature verification.
library PixelP256V1 {
    error InvalidSignature();
    uint256 internal constant ORDER =
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    function verify(bytes32 digest, bytes memory signatureDer, bytes memory publicPoint)
        internal view returns (bool)
    {
        if (publicPoint.length != 65 || publicPoint[0] != 0x04)
            revert InvalidSignature();
        (uint256 r, uint256 s) = decode(signatureDer);
        uint256 x;
        uint256 y;
        assembly {
            x := mload(add(publicPoint, 0x21))
            y := mload(add(publicPoint, 0x41))
        }
        (bool ok, bytes memory result) = address(0x100).staticcall(
            abi.encode(digest, bytes32(r), bytes32(s), x, y));
        return ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    function decode(bytes memory signatureDer) internal pure returns (uint256 r, uint256 s) {
        PixelDerV1.Tlv memory seq = PixelDerV1.exact(signatureDer, 0x30);
        PixelDerV1.Tlv memory ri = PixelDerV1.child(signatureDer, seq, seq.start);
        if (ri.tag != 0x02) revert InvalidSignature();
        PixelDerV1.Tlv memory si = PixelDerV1.child(signatureDer, seq, ri.end);
        if (si.tag != 0x02 || si.end != seq.end) revert InvalidSignature();
        r = _integer(signatureDer, ri);
        s = _integer(signatureDer, si);
        if (r == 0 || r >= ORDER || s == 0 || s >= ORDER)
            revert InvalidSignature();
    }

    function _integer(bytes memory data, PixelDerV1.Tlv memory field)
        private pure returns (uint256 number)
    {
        uint256 start = field.start;
        uint256 length = field.end - start;
        if (length == 0 || length > 33) revert InvalidSignature();
        if (length == 33) {
            if (data[start] != 0 || (uint8(data[start + 1]) & 0x80) == 0)
                revert InvalidSignature();
            start++;
        } else {
            if ((uint8(data[start]) & 0x80) != 0
                || (length > 1 && data[start] == 0
                    && (uint8(data[start + 1]) & 0x80) == 0))
                revert InvalidSignature();
        }
        for (uint256 i = start; i < field.end; i++)
            number = (number << 8) | uint8(data[i]);
    }
}
