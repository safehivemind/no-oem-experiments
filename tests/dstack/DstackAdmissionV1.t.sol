// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {DstackAdmissionV1} from "../../contracts/dstack/DstackAdmissionV1.sol";

contract DstackAdmissionV1Test is Test {
    bytes constant DERIVED = hex"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    bytes constant APP = hex"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    bytes20 constant APP_ID = bytes20(0x1234567890123456789012345678901234567890);
    bytes32 constant CONTEXT = bytes32(uint256(0x1234));
    DstackAdmissionV1 adapter;

    function setUp() public {
        adapter = new DstackAdmissionV1(address(this), vm.addr(3), APP_ID, bytes32(uint256(0x9876)));
    }

    function _signature(uint256 key, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _proof(bytes32 context) internal returns (bytes memory) {
        DstackAdmissionV1.Proof memory p;
        p.derivedCompressedPubkey = DERIVED;
        p.appCompressedPubkey = APP;
        p.appSignature = _signature(2, keccak256(abi.encodePacked("ethereum:", "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")));
        p.kmsSignature = _signature(3, keccak256(abi.encodePacked("dstack-kms-issued:", APP_ID, APP)));
        p.contextSignature = _signature(1, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", context)));
        return abi.encode(p);
    }

    function testExactContextAndDerivedSubject() public {
        bytes memory proof = _proof(CONTEXT);
        assertEq(adapter.verify(CONTEXT, proof), keccak256(DERIVED));
        vm.expectRevert(DstackAdmissionV1.InvalidProof.selector);
        adapter.verify(bytes32(uint256(CONTEXT) + 1), proof);
    }

    function testWrongCallerAndWrongKmsRoot() public {
        bytes memory proof = _proof(CONTEXT);
        vm.prank(address(0xBEEF));
        vm.expectRevert(DstackAdmissionV1.WrongCaller.selector);
        adapter.verify(CONTEXT, proof);
        DstackAdmissionV1 wrong = new DstackAdmissionV1(address(this), vm.addr(2), APP_ID, bytes32(uint256(1)));
        vm.expectRevert(DstackAdmissionV1.InvalidProof.selector);
        wrong.verify(CONTEXT, proof);
    }

    function testMalformedOrChangedKeysFail() public {
        bytes memory proof = _proof(CONTEXT);
        DstackAdmissionV1.Proof memory p = abi.decode(proof, (DstackAdmissionV1.Proof));
        p.derivedCompressedPubkey = hex"02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
        vm.expectRevert(DstackAdmissionV1.InvalidProof.selector);
        adapter.verify(CONTEXT, abi.encode(p));
        p.derivedCompressedPubkey = DERIVED;
        p.appCompressedPubkey = DERIVED;
        vm.expectRevert(DstackAdmissionV1.InvalidProof.selector);
        adapter.verify(CONTEXT, abi.encode(p));
    }

    function testChangedAppIdAndNoComposeInference() public {
        bytes memory proof = _proof(CONTEXT);
        DstackAdmissionV1 wrong = new DstackAdmissionV1(address(this), vm.addr(3), bytes20(uint160(uint160(APP_ID) + 1)), bytes32(uint256(1)));
        vm.expectRevert(DstackAdmissionV1.InvalidProof.selector);
        wrong.verify(CONTEXT, proof);
        // A compose hash is a public deployment policy assumption, not a
        // claim embedded in this signature chain.
        assertEq(adapter.approvedComposeHash(), bytes32(uint256(0x9876)));
    }
}
