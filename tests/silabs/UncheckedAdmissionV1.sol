// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {IAdmissionV1} from "../../contracts/application/IAdmissionV1.sol";

/// TEST ONLY, for a local anvil fork: returns the subject named in the proof
/// without checking evidence. Exercises chip peer policy against real DemoV1.
contract UncheckedAdmissionV1 is IAdmissionV1 {
    function verify(bytes32, bytes calldata proof) external pure returns (bytes32) {
        return abi.decode(proof, (bytes32));
    }
}
