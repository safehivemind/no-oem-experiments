// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {PixelIssuerCacheV1} from "../../contracts/pixel/PixelIssuerCacheV1.sol";

contract PixelIssuerCacheV1Test is Test {
    PixelIssuerCacheV1 cache;
    address constant OPERATOR = address(0x1234);

    function setUp() public {
        cache = new PixelIssuerCacheV1(OPERATOR, bytes32(uint256(1)), bytes32(0), bytes32(uint256(2)));
    }

    function testBatchMatchesSingleAndIsMonotone() public {
        bytes memory a = hex"01";
        bytes memory b = hex"80aabb"; // DER leading 00 is removed by X509 parser.
        bytes[] memory values = new bytes[](2);
        values[0] = a;
        values[1] = b;
        vm.prank(OPERATOR);
        cache.revokeSerials(values);
        assertTrue(cache.isRevokedSerial(a));
        assertTrue(cache.isRevokedSerial(b));
        assertEq(cache.revokedSerialHash(keccak256(a)), true);
        vm.prank(OPERATOR);
        cache.revokeSerial(a); // Same monotone semantics on retry.
        assertTrue(cache.isRevokedSerial(a));
    }

    function testOnlyOperatorAndBoundedInputs() public {
        bytes[] memory one = new bytes[](1);
        one[0] = hex"01";
        vm.expectRevert(PixelIssuerCacheV1.Unauthorized.selector);
        cache.revokeSerials(one);
        vm.prank(OPERATOR);
        vm.expectRevert(PixelIssuerCacheV1.InvalidChain.selector);
        cache.revokeSerials(new bytes[](0));
        one[0] = new bytes(21);
        vm.prank(OPERATOR);
        vm.expectRevert(PixelIssuerCacheV1.InvalidChain.selector);
        cache.revokeSerials(one);
        bytes[] memory tooMany = new bytes[](101);
        vm.prank(OPERATOR);
        vm.expectRevert(PixelIssuerCacheV1.InvalidChain.selector);
        cache.revokeSerials(tooMany);
        assertFalse(cache.isRevokedSerial(hex"01"));
    }

    function testHundredEntryBatchStaysBelowSepoliaTransactionGasCap() public {
        bytes[] memory values = new bytes[](100);
        for (uint256 i; i < values.length; i++) values[i] = abi.encodePacked(uint160(i + 1));
        uint256 beforeGas = gasleft();
        vm.prank(OPERATOR);
        cache.revokeSerials(values);
        uint256 used = beforeGas - gasleft();
        assertLt(used, 16_777_216);
        assertTrue(cache.isRevokedSerial(values[0]));
        assertTrue(cache.isRevokedSerial(values[99]));
    }
}
