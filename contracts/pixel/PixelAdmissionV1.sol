// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IAdmissionV1} from "../application/IAdmissionV1.sol";

/// @notice Boundary for the immutable two-chain Android verifier. The verifier
/// must parse signed DER and verify the fresh image certificate's context
/// challenge and both live key signatures before returning the stable node key.
interface IPixelEvidenceVerifier {
    function verify(bytes32 expectedContext, bytes calldata proof)
        external view returns (
            bytes memory nodePublicKey,
            bytes32 verifiedBootHash,
            bytes32 policyDigest,
            bool deviceLocked,
            bool strongBox
        );
}

/// @notice Context-bound Pixel adapter for the common application interface.
/// This contract requires a reviewed, immutable Android evidence verifier.
/// The candidate PixelEvidenceVerifierV1 still lacks a complete live proof and
/// does not establish that the attested boot persisted until execute.
contract PixelAdmissionV1 is IAdmissionV1 {
    address public immutable application;
    IPixelEvidenceVerifier public immutable evidenceVerifier;
    bytes32 public immutable verifierCodeHash;
    bytes32 public immutable acceptedBootHash;
    bytes32 public immutable acceptedPolicyDigest;

    error InvalidConfiguration();
    error WrongCaller();
    error WrongVerifier();
    error InvalidEvidence();

    constructor(address application_, address verifier_, bytes32 bootHash_, bytes32 policyDigest_) {
        if (application_ == address(0) || verifier_.code.length == 0
            || bootHash_ == 0 || policyDigest_ == 0) revert InvalidConfiguration();
        application = application_;
        evidenceVerifier = IPixelEvidenceVerifier(verifier_);
        verifierCodeHash = verifier_.codehash;
        acceptedBootHash = bootHash_;
        acceptedPolicyDigest = policyDigest_;
    }

    function verify(bytes32 expectedContext, bytes calldata proof)
        external view returns (bytes32 subject)
    {
        if (msg.sender != application) revert WrongCaller();
        if (address(evidenceVerifier).codehash != verifierCodeHash) revert WrongVerifier();
        if (expectedContext == 0 || proof.length == 0 || proof.length > 32768)
            revert InvalidEvidence();
        (bytes memory key, bytes32 bootHash, bytes32 policyDigest,
            bool locked, bool strongBox) = evidenceVerifier.verify(expectedContext, proof);
        if (bootHash != acceptedBootHash
            || policyDigest != acceptedPolicyDigest || !locked || !strongBox
            || key.length != 65 || key[0] != 0x04) revert InvalidEvidence();
        subject = keccak256(key);
    }
}
