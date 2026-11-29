// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {PixelX509TimeV1} from "../../contracts/pixel/PixelX509TimeV1.sol";

contract PixelTimeHarness {
    function valid(bytes memory der, uint256 when_) external pure returns (bool) {
        return PixelX509TimeV1.validAt(der, when_);
    }
}

contract PixelX509TimeV1Test is Test {
    PixelTimeHarness harness = new PixelTimeHarness();

    function testUtcTimeWindow() public {
        bytes memory validity = hex"301e170d3230303931313138303234345a170d3330303930393138303234345a";
        assertTrue(harness.valid(validity, 1_800_000_000));
        assertFalse(harness.valid(validity, 2_000_000_000));
    }

    function testInvalidCalendarDateRejected() public {
        bytes memory validity = hex"301e170d3233303232393030303030305a170d3330303930393138303234345a";
        vm.expectRevert(PixelX509TimeV1.InvalidTime.selector);
        harness.valid(validity, 1_800_000_000);
    }
}
