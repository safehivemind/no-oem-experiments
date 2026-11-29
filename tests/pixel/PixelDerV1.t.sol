// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {PixelDerV1} from "../../contracts/pixel/PixelDerV1.sol";

contract PixelDerHarness {
    function inspect(bytes memory wire) external pure returns (uint32, uint256, uint256) {
        PixelDerV1.Tlv memory tlv = PixelDerV1.exact(wire, 0x30);
        return (tlv.tag, tlv.start, tlv.end);
    }

    function highTag(bytes memory wire) external pure returns (uint32) {
        return PixelDerV1.read(wire, 0, wire.length).tag;
    }
}

contract PixelDerV1Test is Test {
    PixelDerHarness harness = new PixelDerHarness();

    function testCanonicalSequenceAndAndroidTag() public {
        (uint32 tag, uint256 start, uint256 end) = harness.inspect(hex"3003020101");
        assertEq(tag, 0x30);
        assertEq(start, 2);
        assertEq(end, 5);
        assertEq(harness.highTag(hex"bf854003020101"), 0xbf8540);
    }

    function testOverlongAndIndefiniteLengthsRejected() public {
        vm.expectRevert(PixelDerV1.InvalidDer.selector);
        harness.inspect(hex"308103020101");
        vm.expectRevert(PixelDerV1.InvalidDer.selector);
        harness.inspect(hex"30800201010000");
        vm.expectRevert(PixelDerV1.InvalidDer.selector);
        harness.inspect(hex"30820003020101");
        vm.expectRevert(PixelDerV1.InvalidDer.selector);
        harness.inspect(hex"3004020101");
    }

    function testTrailingBytesAndNonminimalHighTagRejected() public {
        vm.expectRevert(PixelDerV1.InvalidDer.selector);
        harness.inspect(hex"300302010100");
        vm.expectRevert(PixelDerV1.InvalidDer.selector);
        harness.highTag(hex"bf801f00");
    }
}
