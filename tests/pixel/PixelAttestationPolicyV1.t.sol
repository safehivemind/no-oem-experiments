// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {PixelAttestationPolicyV1} from "../../contracts/pixel/PixelAttestationPolicyV1.sol";

contract PixelPolicyHarness {
    function check(bytes32 context, PixelAttestationPolicyV1.Pin memory pin,
                   bytes memory node, bytes memory image,
                   bytes memory peer, bytes memory nodeSignature,
                   bytes memory imageSignature, bytes memory peerSignature)
        external view returns (bytes memory)
    {
        return PixelAttestationPolicyV1.check(context, pin, node, image,
            peer, nodeSignature, imageSignature, peerSignature);
    }
}

contract PixelAttestationPolicyV1Test is Test {
    PixelPolicyHarness harness = new PixelPolicyHarness();

    function testMissingPolicyRejectedBeforeParsing() public {
        PixelAttestationPolicyV1.Pin memory pin;
        vm.expectRevert(PixelAttestationPolicyV1.InvalidPixelPolicy.selector);
        harness.check(0, pin, hex"00", hex"00", hex"00", hex"00",
            hex"00", hex"00");
    }
}
