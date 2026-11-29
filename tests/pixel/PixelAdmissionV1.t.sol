// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {PixelAdmissionV1, IPixelEvidenceVerifier} from "../../contracts/pixel/PixelAdmissionV1.sol";

// Exercises adapter binding only. This is not an Android attestation verifier.
contract MockPixelEvidence is IPixelEvidenceVerifier {
    bytes32 public challenge;
    bytes32 public bootHash;
    bytes32 public policyDigest;
    bool public locked = true;
    bool public strongBox = true;
    bytes public key;

    constructor(bytes32 bootHash_, bytes32 policyDigest_) {
        bootHash = bootHash_;
        policyDigest = policyDigest_;
        key = new bytes(65);
        key[0] = 0x04;
        key[1] = 0x01;
    }

    function set(bytes32 challenge_, bytes32 bootHash_, bytes32 policyDigest_, bool locked_, bool strongBox_) external {
        challenge = challenge_;
        bootHash = bootHash_;
        policyDigest = policyDigest_;
        locked = locked_;
        strongBox = strongBox_;
    }

    function verify(bytes32 expectedContext, bytes calldata) external view returns
        (bytes memory, bytes32, bytes32, bool, bool)
    {
        require(expectedContext == challenge, "wrong context");
        return (key, bootHash, policyDigest, locked, strongBox);
    }
}

contract PixelAdmissionV1Test is Test {
    bytes32 constant BOOT = bytes32(uint256(11));
    bytes32 constant POLICY = bytes32(uint256(12));
    bytes32 constant CONTEXT = bytes32(uint256(13));
    MockPixelEvidence mock;
    PixelAdmissionV1 adapter;

    function setUp() public {
        mock = new MockPixelEvidence(BOOT, POLICY);
        adapter = new PixelAdmissionV1(address(this), address(mock), BOOT, POLICY);
        mock.set(CONTEXT, BOOT, POLICY, true, true);
    }

    function testContextAndSubjectBinding() public {
        bytes32 expected = keccak256(mock.key());
        assertEq(adapter.verify(CONTEXT, hex"01"), expected);
        vm.expectRevert("wrong context");
        adapter.verify(bytes32(uint256(99)), hex"01");
    }

    function testCallerAndPostureBoundaries() public {
        vm.prank(address(7));
        vm.expectRevert(PixelAdmissionV1.WrongCaller.selector);
        adapter.verify(CONTEXT, hex"01");
        mock.set(CONTEXT, BOOT, POLICY, false, true);
        vm.expectRevert(PixelAdmissionV1.InvalidEvidence.selector);
        adapter.verify(CONTEXT, hex"01");
        mock.set(CONTEXT, BOOT, POLICY, true, false);
        vm.expectRevert(PixelAdmissionV1.InvalidEvidence.selector);
        adapter.verify(CONTEXT, hex"01");
    }

    function testBootPolicyAndVerifierCodeBoundaries() public {
        mock.set(CONTEXT, bytes32(uint256(9)), POLICY, true, true);
        vm.expectRevert(PixelAdmissionV1.InvalidEvidence.selector);
        adapter.verify(CONTEXT, hex"01");
        mock.set(CONTEXT, BOOT, bytes32(uint256(9)), true, true);
        vm.expectRevert(PixelAdmissionV1.InvalidEvidence.selector);
        adapter.verify(CONTEXT, hex"01");
        vm.etch(address(mock), hex"00");
        vm.expectRevert(PixelAdmissionV1.WrongVerifier.selector);
        adapter.verify(CONTEXT, hex"01");
    }
}
