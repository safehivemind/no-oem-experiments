// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {SilabsVerifierStrict} from "../../contracts/silabs/SilabsVerifier.sol";
import {TEEBridge} from "../../contracts/TEEBridge.sol";
import {P256Verifier} from "../application/P256Verifier.sol";

contract SilabsVerifierStrictTest is Test {
    bytes32 constant AROT = 0x9aeba9ff5301916f82205553e0faedbe4909d30e531cd7138325dbfe662efe5e;
    uint32 constant DEVELOPMENT_LIFECYCLE = 0x4001;
    SilabsVerifierStrict verifier;

    function _proof(string memory file) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile(file), ".proof");
    }

    function setUp() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        bytes memory proof = _proof("fixtures/silabs/arot.json");
        (,,,bytes memory root,,) = abi.decode(proof, (bytes,bytes,bytes,bytes,bytes,bytes));
        bytes32[] memory roots = new bytes32[](1);
        roots[0] = sha256(root);
        verifier = new SilabsVerifierStrict(roots);
        verifier.setAllowedLifecycle(DEVELOPMENT_LIFECYCLE, true);
    }

    function testRealSecureBootTokenAndBridgeAllowlist() public {
        bytes memory proof = _proof("fixtures/silabs/arot.json");
        (bytes32 codeId, bytes memory key, bytes memory userData) = verifier.verify(proof);
        assertEq(codeId, AROT);
        (bytes memory nonce, uint32 lifecycle) = abi.decode(userData,(bytes,uint32));
        assertEq(nonce.length,64);
        assertEq(lifecycle, DEVELOPMENT_LIFECYCLE);
        TEEBridge bridge = new TEEBridge();
        bridge.addVerifier(address(verifier));
        bridge.addAllowedCode(AROT);
        bytes32 member = bridge.register(address(verifier), proof);
        assertEq(member, keccak256(key));
    }

    function testPreBurnTokenRejected() public {
        bytes memory proof = _proof("fixtures/silabs/preburn.json");
        vm.expectRevert(SilabsVerifierStrict.MissingARoT.selector);
        verifier.verify(proof);
    }

    function testDebugLifecycleRequiresExplicitPolicy() public {
        verifier.setAllowedLifecycle(DEVELOPMENT_LIFECYCLE, false);
        vm.expectRevert(abi.encodeWithSelector(SilabsVerifierStrict.LifecycleNotAllowed.selector, DEVELOPMENT_LIFECYCLE));
        verifier.verify(_proof("fixtures/silabs/arot.json"));
    }

    function testForgedApplicationHashRejected() public {
        bytes memory proof = _proof("fixtures/silabs/arot.json");
        (bytes memory leaf,bytes memory batch,bytes memory factory,bytes memory root,bytes memory payload,bytes memory sig)
            = abi.decode(proof,(bytes,bytes,bytes,bytes,bytes,bytes));
        // The final byte of the captured payload is part of the ARoT hash.
        payload[payload.length - 1] = bytes1(uint8(payload[payload.length - 1]) ^ 1);
        vm.expectRevert(SilabsVerifierStrict.InvalidToken.selector);
        verifier.verify(abi.encode(leaf,batch,factory,root,payload,sig));
    }

    function testUncertifiedLeafKeyRejected() public {
        bytes memory proof = _proof("fixtures/silabs/arot.json");
        (bytes memory leaf,bytes memory batch,bytes memory factory,bytes memory root,bytes memory payload,bytes memory sig)
            = abi.decode(proof,(bytes,bytes,bytes,bytes,bytes,bytes));
        // A changed certificate cannot keep the Batch issuer's signature valid.
        leaf[leaf.length - 1] = bytes1(uint8(leaf[leaf.length - 1]) ^ 1);
        vm.expectRevert(SilabsVerifierStrict.InvalidCertificate.selector);
        verifier.verify(abi.encode(leaf,batch,factory,root,payload,sig));
    }

    function testCallerSelectedRootRejected() public {
        bytes memory proof = _proof("fixtures/silabs/arot.json");
        (bytes memory leaf,bytes memory batch,bytes memory factory,bytes memory root,bytes memory payload,bytes memory sig)
            = abi.decode(proof,(bytes,bytes,bytes,bytes,bytes,bytes));
        root[0] = bytes1(uint8(root[0]) ^ 1);
        vm.expectRevert(SilabsVerifierStrict.RootNotAllowed.selector);
        verifier.verify(abi.encode(leaf,batch,factory,root,payload,sig));
    }
}
