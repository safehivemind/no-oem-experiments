// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {SilabsAdmissionV1} from "../../contracts/silabs/SilabsAdmissionV1.sol";
import {SilabsVerifierStrict} from "../../contracts/silabs/SilabsVerifier.sol";
import {P256Verifier} from "../application/P256Verifier.sol";

contract SilabsAdmissionV1Test is Test {
    uint32 constant SECURED_LIFECYCLE = 0x3001;
    uint32 constant DEVELOPMENT_LIFECYCLE = 0x4001;
    bytes32 constant SYNTHETIC_FIRMWARE = 0x5353535353535353535353535353535353535353535353535353535353535353;
    bytes32 constant HARDWARE_FIRMWARE = 0x072d8f79b06143eed636aaee557ae55ea37f4a89322a8cb598b6fa92d315c5f8;
    bytes32 constant LOCKED_REHEARSAL_FIRMWARE = 0xf3e0eaaca61b3b6c821433dd693ae98a9da4cd9b9849ddda3424873680981bfa;

    function _synthetic() internal returns (SilabsAdmissionV1 adapter, bytes memory proof, bytes32 context) {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        string memory fixture = vm.readFile("fixtures/silabs/synthetic-context.json");
        proof = vm.parseJsonBytes(fixture, ".proof");
        bytes32 root = vm.parseJsonBytes32(fixture, ".rootFingerprint");
        context = vm.parseJsonBytes32(fixture, ".context");
        adapter = new SilabsAdmissionV1(address(this), root, SECURED_LIFECYCLE, SYNTHETIC_FIRMWARE);
    }

    function testDevelopmentLifecycleCannotBeConfigured() public {
        vm.expectRevert(abi.encodeWithSelector(SilabsAdmissionV1.InsecureLifecyclePolicy.selector, DEVELOPMENT_LIFECYCLE));
        new SilabsAdmissionV1(address(this), bytes32(uint256(1)), DEVELOPMENT_LIFECYCLE, SYNTHETIC_FIRMWARE);
        vm.expectRevert(abi.encodeWithSelector(SilabsAdmissionV1.InsecureLifecyclePolicy.selector, uint32(0)));
        new SilabsAdmissionV1(address(this), bytes32(uint256(1)), 0, SYNTHETIC_FIRMWARE);
    }

    function testSecureSyntheticContextAndWrongContext() public {
        (SilabsAdmissionV1 adapter, bytes memory proof, bytes32 context) = _synthetic();
        bytes memory publicKey = vm.parseJsonBytes(vm.readFile("fixtures/silabs/synthetic-context.json"), ".publicKey");
        assertEq(adapter.verify(context, proof), keccak256(publicKey));
        vm.expectRevert(SilabsAdmissionV1.WrongContext.selector);
        adapter.verify(bytes32(uint256(context) ^ 1), proof);
    }

    function testOnlyApplicationCanRequestAdmission() public {
        (SilabsAdmissionV1 adapter,,) = _synthetic();
        vm.prank(address(0xBEEF));
        vm.expectRevert(SilabsAdmissionV1.WrongCaller.selector);
        adapter.verify(bytes32(uint256(1)), hex"");
    }

    function testPolicyIsFrozenAtDeployment() public {
        (SilabsAdmissionV1 adapter,,) = _synthetic();
        assertTrue(adapter.frozen());
        vm.expectRevert(SilabsVerifierStrict.Frozen.selector);
        adapter.addRoot(bytes32(uint256(1)));
        vm.expectRevert(SilabsVerifierStrict.Frozen.selector);
        adapter.setAllowedLifecycle(DEVELOPMENT_LIFECYCLE, true);
    }

    function testCapturedDebugTokenRejectedUnderSecurePolicy() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        string memory fixture = vm.readFile("fixtures/silabs/context-hardware-20260922.json");
        bytes memory proof = vm.parseJsonBytes(fixture, ".proof");
        bytes32 context = vm.parseJsonBytes32(fixture, ".expectedContext");
        (,,, bytes memory root,,) = abi.decode(proof, (bytes, bytes, bytes, bytes, bytes, bytes));
        SilabsAdmissionV1 adapter = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE, HARDWARE_FIRMWARE);
        vm.expectRevert(abi.encodeWithSelector(SilabsVerifierStrict.LifecycleNotAllowed.selector, DEVELOPMENT_LIFECYCLE));
        adapter.verify(context, proof);
    }

    function testLockedBoardTokenAcceptedWithExactFirmwareAndContext() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        string memory fixture = vm.readFile("fixtures/silabs/context-v1-join-locked-debug-20260923.json");
        bytes memory proof = vm.parseJsonBytes(fixture, ".proof");
        bytes32 context = vm.parseJsonBytes32(fixture, ".expectedContext");
        (,,, bytes memory root,,) = abi.decode(proof, (bytes, bytes, bytes, bytes, bytes, bytes));
        SilabsAdmissionV1 adapter = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE, LOCKED_REHEARSAL_FIRMWARE);
        assertTrue(adapter.verify(context, proof) != bytes32(0));
        vm.expectRevert(SilabsAdmissionV1.WrongContext.selector);
        adapter.verify(bytes32(uint256(context) ^ 1), proof);
    }

    function testFinalImageTokenAcceptedOnlyUnderItsArot() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        string memory fixture = vm.readFile("fixtures/silabs/context-v1-join-final-20260923.json");
        bytes memory proof = vm.parseJsonBytes(fixture, ".proof");
        bytes32 context = vm.parseJsonBytes32(fixture, ".expectedContext");
        (,,, bytes memory root,,) = abi.decode(proof, (bytes, bytes, bytes, bytes, bytes, bytes));
        SilabsAdmissionV1 adapter = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE,
            0xb070cd72f3bf114dfa658f9ba1948c5a9bd20ca3bbebfda7ab7c9f0300f5a2de);
        assertTrue(adapter.verify(context, proof) != bytes32(0));
        SilabsAdmissionV1 older = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE, LOCKED_REHEARSAL_FIRMWARE);
        vm.expectRevert();
        older.verify(context, proof);
    }

    function testReviewedFinalImageTokenAcceptedOnlyUnderItsArot() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        string memory fixture = vm.readFile("fixtures/silabs/context-v1-join-final2-20260923.json");
        bytes memory proof = vm.parseJsonBytes(fixture, ".proof");
        bytes32 context = vm.parseJsonBytes32(fixture, ".expectedContext");
        (,,, bytes memory root,,) = abi.decode(proof, (bytes, bytes, bytes, bytes, bytes, bytes));
        SilabsAdmissionV1 adapter = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE,
            0x24913c0cdb02b5faeb8474e98afae27246f20a412034c875eacbd895df12ccfe);
        assertTrue(adapter.verify(context, proof) != bytes32(0));
        SilabsAdmissionV1 superseded = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE,
            0xb070cd72f3bf114dfa658f9ba1948c5a9bd20ca3bbebfda7ab7c9f0300f5a2de);
        vm.expectRevert();
        superseded.verify(context, proof);
    }

    function testV2RenewImageTokenAcceptedOnlyUnderItsArot() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        string memory fixture = vm.readFile("fixtures/silabs/context-v2-renew-join-20260923.json");
        bytes memory proof = vm.parseJsonBytes(fixture, ".proof");
        bytes32 context = vm.parseJsonBytes32(fixture, ".expectedContext");
        (,,, bytes memory root,,) = abi.decode(proof, (bytes, bytes, bytes, bytes, bytes, bytes));
        SilabsAdmissionV1 adapter = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE,
            0xdedb3511e0736a81277cec03530735d6eb07fd119a465b4da1762cd0da1ea2af);
        assertTrue(adapter.verify(context, proof) != bytes32(0));
        SilabsAdmissionV1 v1 = new SilabsAdmissionV1(address(this), sha256(root), SECURED_LIFECYCLE,
            0x24913c0cdb02b5faeb8474e98afae27246f20a412034c875eacbd895df12ccfe);
        vm.expectRevert();
        v1.verify(context, proof);
    }

    function testWrongFirmwareRejected() public {
        (SilabsAdmissionV1 adapter, bytes memory proof, bytes32 context) = _synthetic();
        assertTrue(adapter.verify(context, proof) != bytes32(0));
        bytes32 root = vm.parseJsonBytes32(vm.readFile("fixtures/silabs/synthetic-context.json"), ".rootFingerprint");
        SilabsAdmissionV1 wrongImage = new SilabsAdmissionV1(address(this), root, SECURED_LIFECYCLE, HARDWARE_FIRMWARE);
        vm.expectRevert(SilabsAdmissionV1.WrongFirmware.selector);
        wrongImage.verify(context, proof);
    }
}
