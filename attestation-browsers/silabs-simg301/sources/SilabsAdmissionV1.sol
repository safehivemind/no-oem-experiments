// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IAdmissionV1} from "../application/IAdmissionV1.sol";
import {SilabsVerifierStrict} from "./SilabsVerifier.sol";

/// @notice Context-bound Silicon Labs admission for the shared application.
/// A fresh 32-byte token nonce must equal DemoV1's request context exactly.
contract SilabsAdmissionV1 is SilabsVerifierStrict, IAdmissionV1 {
    address public immutable application;
    bytes32 public immutable firmwareMeasurement;
    error WrongCaller();
    error WrongContext();
    error WrongFirmware();
    error InsecureLifecyclePolicy(uint32 lifecycle);

    constructor(address application_, bytes32 rootFingerprint, uint32 lifecycle, bytes32 firmwareMeasurement_)
        SilabsVerifierStrict(_root(rootFingerprint))
    {
        if (application_ == address(0) || rootFingerprint == 0 || firmwareMeasurement_ == 0)
            revert InvalidCertificate();
        // The fresh application must never grant admission to a debug lifecycle.
        // Pin one exact value within PSA's SECURED (0x30xx) band.
        if ((lifecycle & 0xffffff00) != 0x3000)
            revert InsecureLifecyclePolicy(lifecycle);
        application = application_;
        firmwareMeasurement = firmwareMeasurement_;
        allowedLifecycle[lifecycle] = true;
        frozen = true;
    }

    function verify(bytes32 expectedContext, bytes calldata proof)
        external view returns (bytes32 subject)
    {
        if (msg.sender != application) revert WrongCaller();
        (bytes32 measuredFirmware, bytes memory pubkey, bytes memory userData) = _verify(proof);
        if (measuredFirmware != firmwareMeasurement) revert WrongFirmware();
        (bytes memory nonce,) = abi.decode(userData, (bytes, uint32));
        if (nonce.length != 32 || abi.decode(nonce, (bytes32)) != expectedContext)
            revert WrongContext();
        subject = keccak256(pubkey);
    }

    function _root(bytes32 fingerprint) private pure returns (bytes32[] memory roots) {
        roots = new bytes32[](1);
        roots[0] = fingerprint;
    }
}
