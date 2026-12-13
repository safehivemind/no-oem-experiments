// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {Script, console} from "forge-std/Script.sol";
import {CDRegistry} from "../src/CDRegistry.sol";

/// CDS=<registry> COPY=<tools/cd_args.py output for your signed copy> forge script script/Register.s.sol --rpc-url $RPC --account me --broadcast
/// Registers a re-signed copy of the approved build. Anyone may call it; it reverts unless the copy matches.
contract Register is Script {
    function run() external {
        string memory j = vm.readFile(vm.envString("COPY"));
        CDRegistry.Seal memory s = CDRegistry.Seal(vm.parseJsonBytes(j, ".infoPrefix"), vm.parseJsonString(j, ".bundleId"), vm.parseJsonBytes(j, ".infoSuffix"),
            vm.parseJsonBytes(j, ".resPrefix"), vm.parseJsonBytes32(j, ".profileHash"), vm.parseJsonBytes(j, ".resSuffix"));
        vm.startBroadcast();
        bytes32 h = CDRegistry(vm.envAddress("CDS")).registerBuild(vm.parseJsonBytes(j, ".cd"), vm.parseJsonBytes(j, ".page0"), vm.parseJsonBytes(j, ".ent"), s);
        vm.stopBroadcast();
        console.logBytes32(h);
    }
}
