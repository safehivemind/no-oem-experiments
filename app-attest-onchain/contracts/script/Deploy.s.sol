// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {Script} from "forge-std/Script.sol";
import {AppleEndorsements} from "../src/attest/AppleEndorsements.sol";
import {CDRegistry} from "../src/CDRegistry.sol";
import {AppleAttestAnyBuildV1} from "../src/AppleAttestRegistryV1.sol";
import {MacCheckIn, IAttestVerifier} from "../src/MacCheckIn.sol";
import {TestAttest} from "../test/TestAttest.sol";

/// CDS=<a CDRegistry the broadcaster deployed: forge create src/CDRegistry.sol:CDRegistry> BUILD=<tools/cd_args.py output for the approved app> OUT=deployments/<name>.json
/// Base Sepolia: ENDORSEMENTS=0xb3263f9B42F42d0F8cCABB7014b2EE189580dd81 INTERMEDIATE=0xb4fb420570c9ae811939c8953a785ed10beeca40453a89404f36e87a12b88d90 forge script script/Deploy.s.sol --rpc-url $RPC --account deployer --broadcast
/// anvil: LOCAL_INTERMEDIATE=<DER hex> forge script ... deploys its own AppleEndorsements and the TestAttest verifier.
/// Approves the build in that CDRegistry, registers its own CDHash, and deploys the verifier and the MacCheckIn contract.
contract Deploy is Script {
    function run() external {
        string memory j = vm.readFile(vm.envString("BUILD"));
        CDRegistry.Seal memory s = CDRegistry.Seal(vm.parseJsonBytes(j, ".infoPrefix"), vm.parseJsonString(j, ".bundleId"), vm.parseJsonBytes(j, ".infoSuffix"),
            vm.parseJsonBytes(j, ".resPrefix"), vm.parseJsonBytes32(j, ".profileHash"), vm.parseJsonBytes(j, ".resSuffix"));
        (bytes memory cd, bytes memory page0, bytes memory ent) = (vm.parseJsonBytes(j, ".cd"), vm.parseJsonBytes(j, ".page0"), vm.parseJsonBytes(j, ".ent"));
        bool local = vm.envExists("LOCAL_INTERMEDIATE");
        require(!local || block.chainid == 31337, "TestAttest is for anvil only");
        vm.startBroadcast();
        (, address me,) = vm.readCallers();
        AppleEndorsements en = local ? new AppleEndorsements() : AppleEndorsements(vm.envAddress("ENDORSEMENTS"));
        bytes32 intermediate = local ? en.endorseIntermediate(vm.envBytes("LOCAL_INTERMEDIATE")) : vm.envBytes32("INTERMEDIATE");
        CDRegistry cds = CDRegistry(vm.envAddress("CDS"));
        cds.setBuild(cd, page0, ent, s);
        cds.registerBuild(cd, page0, ent, s);
        address gb = vm.computeCreateAddress(me, vm.getNonce(me) + 1);
        address attest = local ? address(new TestAttest(en, gb, cds)) : address(new AppleAttestAnyBuildV1(en, gb, cds, bytes16("appattest"), 6, false));
        require(address(new MacCheckIn(IAttestVerifier(attest), cds.buildId())) == gb, "checkin address");
        vm.stopBroadcast();
        string memory o = "d";
        vm.serializeUint(o, "chainid", block.chainid);
        vm.serializeBytes32(o, "intermediate", intermediate);
        vm.serializeAddress(o, "cds", address(cds));
        vm.serializeAddress(o, "verifier", attest);
        vm.writeJson(vm.serializeAddress(o, "checkin", gb), vm.envString("OUT"));
    }
}
