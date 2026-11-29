// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {PixelP256V1} from "../../contracts/pixel/PixelP256V1.sol";
import {PixelDerV1} from "../../contracts/pixel/PixelDerV1.sol";

contract PixelP256Harness {
    function decode(bytes memory der) external pure returns (uint256, uint256) {
        return PixelP256V1.decode(der);
    }
}

contract PixelP256V1Test is Test {
    PixelP256Harness harness = new PixelP256Harness();

    function testCanonicalSignature() public {
        (uint256 r, uint256 s) = harness.decode(hex"3006020101020102");
        assertEq(r, 1);
        assertEq(s, 2);
    }

    function testNoncanonicalIntegersRejected() public {
        vm.expectRevert(PixelP256V1.InvalidSignature.selector);
        harness.decode(hex"300702020001020102");
        vm.expectRevert(PixelP256V1.InvalidSignature.selector);
        harness.decode(hex"3006020180020102");
        vm.expectRevert(PixelP256V1.InvalidSignature.selector);
        harness.decode(hex"3006020100020102");
        vm.expectRevert(PixelDerV1.InvalidDer.selector);
        harness.decode(hex"3006020101020102ff");
    }
}
