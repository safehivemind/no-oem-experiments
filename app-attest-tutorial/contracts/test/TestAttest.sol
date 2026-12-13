// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {AppleEndorsements} from "../src/attest/AppleEndorsements.sol";
import {CDRegistry} from "../src/CDRegistry.sol";
import {AppleAttestAnyBuildV1} from "../src/AppleAttestRegistryV1.sol";

/// Local anvil tests only: the real verifier, plus setKey to enroll a software P-256 key without Apple's
/// certificate. Assertions from that key still go through the real authenticator-data, CDHash and counter checks.
contract TestAttest is AppleAttestAnyBuildV1 {
    constructor(AppleEndorsements e, address registry_, CDRegistry cds_) AppleAttestAnyBuildV1(e, registry_, cds_, bytes16("appattest"), 6, false) {}
    function setKey(bytes32 kid, uint256 x, uint256 y) external { _storeKey(kid, x, y, type(uint64).max); }
}
