// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IPixelEvidenceVerifier} from "./PixelAdmissionV1.sol";
import {PixelProofV1} from "./PixelProofV1.sol";
import {PixelIssuerCacheV1} from "./PixelIssuerCacheV1.sol";
import {PixelX509LeafV1} from "./PixelX509LeafV1.sol";
import {PixelX509CaV1} from "./PixelX509CaV1.sol";
import {PixelX509TimeV1} from "./PixelX509TimeV1.sol";
import {PixelP256V1} from "./PixelP256V1.sol";
import {PixelAttestationPolicyV1} from "./PixelAttestationPolicyV1.sol";
import {PixelRequestV2} from "./PixelRequestV2.sol";

/// @notice Two fresh leaf chains, authenticated by on-chain cached Google
/// intermediate certificates, followed by the exact StrongBox request policy.
/// The cache's CRL snapshot remains an explicitly audited external input.
contract PixelEvidenceVerifierV1 is IPixelEvidenceVerifier {
    error InvalidConfiguration();
    error InvalidEvidence();
    error WrongCacheCode();

    address public immutable application;
    PixelIssuerCacheV1 public immutable issuerCache;
    bytes32 public immutable issuerCacheCodeHash;
    bytes32 public immutable acceptedBootHash;
    bytes32 public immutable acceptedSigningCertDigest;
    bytes32 public immutable acceptedPolicyDigest;

    constructor(address application_, address cache_, bytes32 bootHash_,
                bytes32 signingCertDigest_, bytes32 policyDigest_) {
        if (application_ == address(0) || cache_.code.length == 0
            || bootHash_ == 0 || signingCertDigest_ == 0 || policyDigest_ == 0)
            revert InvalidConfiguration();
        application = application_;
        issuerCache = PixelIssuerCacheV1(cache_);
        issuerCacheCodeHash = cache_.codehash;
        acceptedBootHash = bootHash_;
        acceptedSigningCertDigest = signingCertDigest_;
        acceptedPolicyDigest = policyDigest_;
    }

    function verify(bytes32 expectedContext, bytes calldata encoded)
        external view returns (bytes memory nodePublicKey, bytes32 verifiedBootHash,
            bytes32 policyDigest, bool deviceLocked, bool strongBox)
    {
        if (issuerCacheCodeHash != address(issuerCache).codehash)
            revert WrongCacheCode();
        if (expectedContext == 0) revert InvalidEvidence();
        PixelProofV1.Proof memory proof = PixelProofV1.decode(encoded);
        PixelRequestV2.check(application, acceptedPolicyDigest, expectedContext,
            proof.requestAbi, proof.peerPoint);
        _verifyChain(proof.nodeChain);
        _verifyChain(proof.imageChain);
        PixelAttestationPolicyV1.Pin memory pin = PixelAttestationPolicyV1.Pin({
            application: application,
            adapter: msg.sender,
            expectedBootHash: acceptedBootHash,
            expectedSigningCertDigest: acceptedSigningCertDigest
        });
        nodePublicKey = PixelAttestationPolicyV1.check(expectedContext, pin,
            proof.nodeChain[0], proof.imageChain[0],
            proof.peerPoint, proof.nodeSignature, proof.imageSignature,
            proof.peerSignature);
        return (nodePublicKey, acceptedBootHash, acceptedPolicyDigest, true, true);
    }

    function _verifyChain(bytes[] memory chain) private view {
        // The reviewed Pixel 6 StrongBox profile has leaf, P-256 issuer,
        // P-384 issuer, and pinned Google root in this exact order.
        if (chain.length != 4) revert InvalidEvidence();
        bytes32 tier1Hash = keccak256(chain[1]);
        if (!issuerCache.isTrustedTier1(tier1Hash)) revert InvalidEvidence();
        (bytes32 tier2Hash, bytes32 rootHash) = issuerCache.chainParents(tier1Hash);
        if (keccak256(chain[2]) != tier2Hash || keccak256(chain[3]) != rootHash)
            revert InvalidEvidence();
        PixelX509CaV1.Certificate memory issuer = PixelX509CaV1.parse(chain[1]);
        PixelX509LeafV1.Leaf memory leaf = PixelX509LeafV1.parse(chain[0]);
        if (issuer.keyKind != PixelX509CaV1.KeyKind.P256
            || !leaf.digitalSignature
            || keccak256(leaf.issuerName) != keccak256(issuer.subjectName)
            || issuerCache.isRevokedSerial(leaf.serial)
            || (!issuerCache.oldFactoryTier1(tier1Hash)
                && !PixelX509TimeV1.validAt(leaf.validity, block.timestamp))
            || !PixelP256V1.verify(sha256(leaf.tbs), leaf.signatureDer,
                issuer.publicKey)) revert InvalidEvidence();
    }
}
