// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IVerifier} from "./IVerifier.sol";

/// @title Stm32DuaVerifier
/// @notice IVerifier adapter for STM32U375/U385 DUA (Device Unique Attestation).
///
/// The chip signs a PSA EAT (COSE_Sign1, ES256) with its per-device P-256
/// DUA_USER_FU key. The off-chain host verifies the leaf->root X.509 chain
/// against ST's published `ST CA 01 for STM32 User` root and pins that root's
/// SHA-256 fingerprint into this proof. On-chain the verifier:
///   1. secp256r1-verifies (r,s) over the COSE payload digest with the device
///      pubkey, via the RIP-7212 precompile at 0x100.
///   2. Requires the ST root fingerprint to be in an owner-managed allowlist.
///   3. Returns:
///        codeId   = measurement (firmware SHA-256 from the SW-components claim)
///        pubkey   = devicePubkeyXY (the per-device P-256 key)
///        userData = abi.encode(nonce) (attested challenge / freshness)
///
/// See stm32u3-dua/PROTOCOL.md sections 4 + 5 for the wire contract.
contract Stm32DuaVerifier is IVerifier {
    /// secp256r1 verification precompile (RIP-7212).
    address constant P256_VERIFY = address(0x100);

    /// SHA-256 fingerprints of pinned ST DUA root certificates.
    mapping(bytes32 => bool) public allowedRootFingerprints;

    address public owner;

    event RootAllowed(bytes32 indexed sha256Fingerprint);
    event RootRemoved(bytes32 indexed sha256Fingerprint);

    error NotOwner();
    error RootNotAllowed(bytes32 sha256Fingerprint);
    error InvalidSignature();

    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }

    constructor(bytes32[] memory initialRoots) {
        owner = msg.sender;
        for (uint256 i = 0; i < initialRoots.length; i++) {
            allowedRootFingerprints[initialRoots[i]] = true;
            emit RootAllowed(initialRoots[i]);
        }
    }

    // --- Admin ---

    function addRoot(bytes32 sha256Fingerprint) external onlyOwner {
        allowedRootFingerprints[sha256Fingerprint] = true;
        emit RootAllowed(sha256Fingerprint);
    }

    function removeRoot(bytes32 sha256Fingerprint) external onlyOwner {
        allowedRootFingerprints[sha256Fingerprint] = false;
        emit RootRemoved(sha256Fingerprint);
    }

    // --- IVerifier ---

    function verify(bytes calldata proof)
        external
        view
        override
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        return _verifyProof(proof);
    }

    function verifyAndCache(bytes calldata proof)
        external
        override
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        return _verifyProof(proof);
    }

    function _verifyProof(bytes calldata proof)
        internal
        view
        returns (bytes32 codeId, bytes memory pubkey, bytes memory userData)
    {
        (
            bytes memory devicePubkeyXY,
            bytes32 cosePayloadDigest,
            bytes32 r,
            bytes32 s,
            bytes32 measurement,
            bytes32 nonce,
            bytes32 stRootFingerprint
        ) = abi.decode(proof, (bytes, bytes32, bytes32, bytes32, bytes32, bytes32, bytes32));

        if (!allowedRootFingerprints[stRootFingerprint]) revert RootNotAllowed(stRootFingerprint);

        // devicePubkeyXY is X9.62 uncompressed (0x04 || X[32] || Y[32]).
        (bytes32 qx, bytes32 qy) = _splitPubkey(devicePubkeyXY);

        if (!_p256Verify(cosePayloadDigest, r, s, qx, qy)) revert InvalidSignature();

        return (measurement, devicePubkeyXY, abi.encode(nonce));
    }

    function _splitPubkey(bytes memory pk) internal pure returns (bytes32 qx, bytes32 qy) {
        if (pk.length != 65 || pk[0] != 0x04) revert InvalidSignature();
        assembly {
            qx := mload(add(pk, 33))
            qy := mload(add(pk, 65))
        }
    }

    function _p256Verify(bytes32 hash, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy)
        internal
        view
        returns (bool)
    {
        (bool ok, bytes memory out) = P256_VERIFY.staticcall(abi.encodePacked(hash, r, s, qx, qy));
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }
}
