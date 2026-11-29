// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/// @notice Strict decoder for the Pixel supervisor's version-2 admission proof.
/// This library authenticates no certificate; consumers must verify every DER
/// field and signature before using any decoded byte as authority.
library PixelProofV1 {
    error MalformedProof();

    struct Proof {
        bytes requestAbi;
        bytes peerPoint;
        bytes[] nodeChain;
        bytes[] imageChain;
        bytes nodeSignature;
        bytes imageSignature;
        bytes peerSignature;
    }

    function decode(bytes calldata wire) internal pure returns (Proof memory proof) {
        if (wire.length < 11 || wire.length > 32768 || uint8(wire[0]) != 2)
            revert MalformedProof();
        uint256 offset = 1;
        (proof.requestAbi, offset) = _field(wire, offset);
        (proof.peerPoint, offset) = _field(wire, offset);
        if (proof.requestAbi.length != 448 || proof.peerPoint.length != 65
            || uint8(proof.peerPoint[0]) != 4) revert MalformedProof();
        (proof.nodeChain, offset) = _chain(wire, offset);
        (proof.imageChain, offset) = _chain(wire, offset);
        (proof.nodeSignature, offset) = _field(wire, offset);
        (proof.imageSignature, offset) = _field(wire, offset);
        (proof.peerSignature, offset) = _field(wire, offset);
        if (offset != wire.length || proof.nodeSignature.length > 96
            || proof.imageSignature.length > 96 || proof.peerSignature.length > 96)
            revert MalformedProof();
    }

    function _chain(bytes calldata wire, uint256 offset)
        private pure returns (bytes[] memory chain, uint256 next)
    {
        if (offset >= wire.length) revert MalformedProof();
        uint256 count = uint8(wire[offset]);
        if (count < 2 || count > 8) revert MalformedProof();
        offset++;
        chain = new bytes[](count);
        for (uint256 i; i < count; i++) {
            (chain[i], offset) = _field(wire, offset);
            if (chain[i].length < 4 || uint8(chain[i][0]) != 0x30)
                revert MalformedProof();
        }
        return (chain, offset);
    }

    function _field(bytes calldata wire, uint256 offset)
        private pure returns (bytes memory value, uint256 next)
    {
        if (offset + 2 > wire.length) revert MalformedProof();
        uint256 length = (uint16(uint8(wire[offset])) << 8) | uint16(uint8(wire[offset + 1]));
        offset += 2;
        if (length == 0 || length > 8192 || length > wire.length - offset)
            revert MalformedProof();
        return (wire[offset:offset + length], offset + length);
    }
}
