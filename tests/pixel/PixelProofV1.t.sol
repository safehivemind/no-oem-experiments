// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {PixelProofV1} from "../../contracts/pixel/PixelProofV1.sol";

contract PixelProofHarness {
    function decode(bytes calldata wire) external pure returns (PixelProofV1.Proof memory) {
        return PixelProofV1.decode(wire);
    }
}

contract PixelProofV1Test is Test {
    PixelProofHarness harness = new PixelProofHarness();

    function sample() internal pure returns (bytes memory) {
        bytes memory peer = new bytes(65);
        peer[0] = 0x04;
        return bytes.concat(hex"02", hex"01c0", new bytes(448),
            hex"0041", peer,
            hex"0200043002010100043002010102000430020102000430020103"
            hex"000330010100033001020003300103");
    }

    function testStrictProofShape() public {
        assertEq(sha256(sample()),
            0x12a285b5e100c90ea5c15cd0a525939cad1311256dd174c185d8d4457e7ada86);
        PixelProofV1.Proof memory proof = harness.decode(sample());
        assertEq(proof.requestAbi.length, 448);
        assertEq(proof.peerPoint.length, 65);
        assertEq(proof.nodeChain.length, 2);
        assertEq(proof.imageChain.length, 2);
        assertEq(proof.nodeSignature, hex"300101");
        assertEq(proof.imageSignature, hex"300102");
        assertEq(proof.peerSignature, hex"300103");
    }

    function testWrongVersionAndTrailingBytesRejected() public {
        bytes memory wrongVersion = sample();
        wrongVersion[0] = 0x01;
        vm.expectRevert(PixelProofV1.MalformedProof.selector);
        harness.decode(wrongVersion);
        vm.expectRevert(PixelProofV1.MalformedProof.selector);
        harness.decode(bytes.concat(sample(), hex"00"));
    }

    function testTruncationRejected() public {
        bytes memory wire = sample();
        for (uint256 i = 0; i < wire.length; i++) {
            bytes memory truncated = new bytes(i);
            for (uint256 j; j < i; j++) truncated[j] = wire[j];
            vm.expectRevert(PixelProofV1.MalformedProof.selector);
            harness.decode(truncated);
        }
    }
}
