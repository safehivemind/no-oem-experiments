// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {Test} from "forge-std/Test.sol";
import {P256Verifier} from "./P256Verifier.sol";
import {AppleEndorsements} from "../src/attest/AppleEndorsements.sol";
import {CDRegistry} from "../src/CDRegistry.sol";
import {AppleAttestAnyBuildV1} from "../src/AppleAttestRegistryV1.sol";

/// A real v1 key from the Mac mini (approved dev build b24b66b4, 2026-11-24) enrolls through the template
/// CDRegistry and the real verifier; its assertion verifies once and is refused as a replay.
/// The test contract stands in as the verifier's registry (the MacCheckIn contract in a deployment).
contract RealCaptureTest is Test {
    function test_realKeyEnrollsAssertsOnceThroughTemplateRegistry() public {
        vm.etch(address(0x100), address(new P256Verifier()).code);
        string memory j = vm.readFile("test/fixtures/v1-capture.json");
        vm.warp(vm.parseJsonUint(j, ".at"));
        AppleEndorsements en = new AppleEndorsements();
        bytes32 id = en.endorseIntermediate(vm.parseJsonBytes(j, ".intermediate"));
        string memory b = vm.readFile("test/fixtures/v1-dev.json");
        CDRegistry cds = new CDRegistry();
        CDRegistry.Seal memory s = CDRegistry.Seal(vm.parseJsonBytes(b, ".infoPrefix"), vm.parseJsonString(b, ".bundleId"), vm.parseJsonBytes(b, ".infoSuffix"),
            vm.parseJsonBytes(b, ".resPrefix"), vm.parseJsonBytes32(b, ".profileHash"), vm.parseJsonBytes(b, ".resSuffix"));
        (bytes memory cd, bytes memory page0, bytes memory ent) = (vm.parseJsonBytes(b, ".cd"), vm.parseJsonBytes(b, ".page0"), vm.parseJsonBytes(b, ".ent"));
        cds.setBuild(cd, page0, ent, s);
        bytes32 cdhash = cds.registerBuild(cd, page0, ent, s);
        AppleAttestAnyBuildV1 v = new AppleAttestAnyBuildV1(en, address(this), cds, bytes16("appattest"), 3, false);
        uint256 snap = vm.snapshotState();
        cds.revokeBuild(cds.buildId());
        vm.expectRevert("build not admitted");
        v.enroll(vm.parseJsonBytes(j, ".cert"), vm.parseJsonBytes(j, ".auth"), vm.parseJsonBytes(j, ".clientData"), id);
        vm.revertToState(snap);
        v.enroll(vm.parseJsonBytes(j, ".cert"), vm.parseJsonBytes(j, ".auth"), vm.parseJsonBytes(j, ".clientData"), id);
        bytes memory proof = vm.parseJsonBytes(j, ".proof");
        bytes32 context = vm.parseJsonBytes32(j, ".context");
        vm.expectRevert("assertion signature");
        v.verify(bytes32(uint256(context) ^ 1), proof);
        bytes32 kid = v.verify(context, proof);
        assertEq(kid, vm.parseJsonBytes32(j, ".kid"));
        (, bytes32 got,,,) = v.assertionEvidence(kid);
        assertEq(got, cdhash);
        assertEq(cds.buildOf(got), cds.buildId());
        vm.expectRevert("assertion replay");
        v.verify(context, proof);
    }
}
