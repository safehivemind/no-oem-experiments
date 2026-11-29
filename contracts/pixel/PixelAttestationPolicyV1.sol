// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelX509LeafV1} from "./PixelX509LeafV1.sol";
import {PixelAndroidAttestV1} from "./PixelAndroidAttestV1.sol";
import {PixelP256V1} from "./PixelP256V1.sol";

/// @notice Checks the two authenticated leaves and their fresh request link.
/// The caller must verify both certificate chains to a pinned Google root
/// before using this library. This is intentionally internal, not a verifier
/// that can be deployed as PixelAdmissionV1's evidenceVerifier.
library PixelAttestationPolicyV1 {
    error InvalidPixelPolicy();

    bytes constant PACKAGE = "com.edgetee.supervisor";
    bytes constant FRESH_DOMAIN = "No-OEM Pixel image attest v2";
    bytes constant LINK_DOMAIN = "No-OEM Pixel node image peer link v2";
    bytes16 constant HEX = "0123456789abcdef";

    struct Pin {
        address application;
        address adapter;
        bytes32 expectedBootHash;
        bytes32 expectedSigningCertDigest;
    }

    function check(bytes32 expectedContext, Pin memory pin,
                   bytes memory nodeLeafDer, bytes memory imageLeafDer,
                   bytes memory peerPoint,
                   bytes memory nodeLinkSignature,
                   bytes memory imageLinkSignature,
                   bytes memory peerLinkSignature)
        internal view returns (bytes memory nodePublicPoint)
    {
        if (expectedContext == 0 || pin.application == address(0)
            || pin.adapter == address(0) || pin.expectedBootHash == 0
            || pin.expectedSigningCertDigest == 0) revert InvalidPixelPolicy();
        PixelX509LeafV1.Leaf memory node = PixelX509LeafV1.parse(nodeLeafDer);
        PixelX509LeafV1.Leaf memory image = PixelX509LeafV1.parse(imageLeafDer);
        PixelAndroidAttestV1.Facts memory nodeFacts =
            PixelAndroidAttestV1.parse(node.attestation);
        PixelAndroidAttestV1.Facts memory imageFacts =
            PixelAndroidAttestV1.parse(image.attestation);
        if (keccak256(nodeFacts.challenge) != keccak256(abi.encodePacked(
                _hex(pin.expectedBootHash), "/1/yellow"))
            || !nodeFacts.deviceLocked || nodeFacts.verifiedBootState != 1
            || nodeFacts.verifiedBootHash != pin.expectedBootHash
            || nodeFacts.signingCertDigest != pin.expectedSigningCertDigest
            || imageFacts.signingCertDigest != pin.expectedSigningCertDigest
            || keccak256(nodeFacts.packageName) != keccak256(PACKAGE)
            || keccak256(imageFacts.packageName) != keccak256(PACKAGE)
            || !imageFacts.deviceLocked || imageFacts.verifiedBootState != 1
            || imageFacts.verifiedBootHash != pin.expectedBootHash)
            revert InvalidPixelPolicy();
        bytes32 freshChallenge = keccak256(abi.encodePacked(FRESH_DOMAIN,
            uint256(block.chainid), pin.application, pin.adapter, expectedContext,
            peerPoint));
        if (imageFacts.challenge.length != 32
            || keccak256(imageFacts.challenge) != keccak256(abi.encodePacked(freshChallenge)))
            revert InvalidPixelPolicy();
        bytes memory link = abi.encodePacked(LINK_DOMAIN, uint256(block.chainid),
            pin.application, pin.adapter, expectedContext, node.publicPoint,
            image.publicPoint, peerPoint, pin.expectedBootHash);
        bytes32 digest = sha256(link);
        if (!PixelP256V1.verify(digest, nodeLinkSignature, node.publicPoint)
            || !PixelP256V1.verify(digest, imageLinkSignature, image.publicPoint)
            || !PixelP256V1.verify(digest, peerLinkSignature, peerPoint))
            revert InvalidPixelPolicy();
        return node.publicPoint;
    }

    function _hex(bytes32 value) private pure returns (bytes memory out) {
        out = new bytes(64);
        for (uint256 i; i < 32; i++) {
            uint8 b = uint8(value[i]);
            out[2 * i] = HEX[b >> 4];
            out[2 * i + 1] = HEX[b & 0x0f];
        }
    }
}
