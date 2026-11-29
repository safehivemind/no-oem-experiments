// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {DemoV1} from "../application/DemoV1.sol";

/// @notice Rebuilds the complete DemoV1 context from the exact proof request.
library PixelRequestV2 {
    error InvalidRequestBinding();

    bytes32 internal constant PIXEL_FAMILY =
        0x4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b;

    function check(address application, bytes32 policyDigest,
                   bytes32 expectedContext, bytes memory requestAbi,
                   bytes memory peerPoint) internal view {
        if (application == address(0) || policyDigest == 0 || expectedContext == 0
            || requestAbi.length != 448 || peerPoint.length != 65
            || uint8(peerPoint[0]) != 4) revert InvalidRequestBinding();
        DemoV1.Request memory request = abi.decode(requestAbi, (DemoV1.Request));
        if (keccak256(abi.encode(request)) != keccak256(requestAbi)
            || request.category != keccak256(abi.encode(uint256(1),
                PIXEL_FAMILY, policyDigest))
            || request.sessionKeyHash != keccak256(peerPoint)
            || keccak256(abi.encode("NO_OEM_APPLICATION_V1", block.chainid,
                application, request)) != expectedContext)
            revert InvalidRequestBinding();
    }
}
