// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {P384} from "../P384.sol";
import {PixelDerV1} from "./PixelDerV1.sol";

/// @notice Strict DER and range gate for the reviewed P-384 implementation.
library PixelP384V1 {
    error InvalidSignature();

    uint256 constant ORDER_HI = 0xffffffffffffffffffffffffffffffff;
    uint256 constant ORDER_LO =
        0xffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973;

    function verify(bytes32 digest, bytes memory signatureDer, bytes memory publicPoint)
        internal view returns (bool)
    {
        if (publicPoint.length != 97 || publicPoint[0] != 0x04)
            revert InvalidSignature();
        (uint256 rhi, uint256 rlo, uint256 shi, uint256 slo) = decode(signatureDer);
        (uint256 xhi, uint256 xlo) = _coordinate(publicPoint, 1);
        (uint256 yhi, uint256 ylo) = _coordinate(publicPoint, 49);
        return P384.verify(xhi, xlo, yhi, ylo, uint256(digest),
            rhi, rlo, shi, slo);
    }

    function decode(bytes memory signatureDer)
        internal pure returns (uint256 rhi, uint256 rlo, uint256 shi, uint256 slo)
    {
        PixelDerV1.Tlv memory seq = PixelDerV1.exact(signatureDer, 0x30);
        PixelDerV1.Tlv memory r = PixelDerV1.child(signatureDer, seq, seq.start);
        if (r.tag != 0x02) revert InvalidSignature();
        PixelDerV1.Tlv memory s = PixelDerV1.child(signatureDer, seq, r.end);
        if (s.tag != 0x02 || s.end != seq.end) revert InvalidSignature();
        (rhi, rlo) = _integer(signatureDer, r);
        (shi, slo) = _integer(signatureDer, s);
        if (!_validScalar(rhi, rlo) || !_validScalar(shi, slo))
            revert InvalidSignature();
    }

    function _integer(bytes memory data, PixelDerV1.Tlv memory field)
        private pure returns (uint256 hi, uint256 lo)
    {
        uint256 start = field.start;
        uint256 length = field.end - start;
        if (length == 0 || length > 49) revert InvalidSignature();
        if (data[start] == 0) {
            if (length == 1 || (uint8(data[start + 1]) & 0x80) == 0)
                revert InvalidSignature();
            start++;
        } else if ((uint8(data[start]) & 0x80) != 0) {
            revert InvalidSignature();
        }
        uint256 remaining = field.end - start;
        if (remaining > 48) revert InvalidSignature();
        for (uint256 i; i < remaining; i++) {
            if (i < remaining - (remaining > 32 ? 32 : remaining))
                hi = (hi << 8) | uint8(data[start + i]);
            else lo = (lo << 8) | uint8(data[start + i]);
        }
    }

    function _coordinate(bytes memory point, uint256 start)
        private pure returns (uint256 hi, uint256 lo)
    {
        for (uint256 i; i < 16; i++) hi = (hi << 8) | uint8(point[start + i]);
        for (uint256 i; i < 32; i++) lo = (lo << 8) | uint8(point[start + 16 + i]);
    }

    function _validScalar(uint256 hi, uint256 lo) private pure returns (bool) {
        return (hi != 0 || lo != 0)
            && (hi < ORDER_HI || (hi == ORDER_HI && lo < ORDER_LO));
    }
}
