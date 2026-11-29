// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelX509CaV1} from "./PixelX509CaV1.sol";
import {PixelX509TimeV1} from "./PixelX509TimeV1.sol";
import {PixelP256V1} from "./PixelP256V1.sol";
import {PixelP384V1} from "./PixelP384V1.sol";
import {PixelRsaSha256V1} from "./PixelRsaSha256V1.sol";

/// @notice On-chain verified intermediate cache for two-chain Pixel admission.
/// Google root DER hashes and a public CRL snapshot digest are immutable
/// deployment inputs. The revocation map is monotonic: it can only deny.
/// Absence from Google's changing HTTPS status list is an external audit
/// assumption; this contract cannot cryptographically prove that absence.
contract PixelIssuerCacheV1 {
    error InvalidConfiguration();
    error InvalidChain();
    error Unauthorized();

    uint256 public constant MAX_REVOCATION_BATCH = 100;

    address public immutable revocationOperator;
    bytes32 public immutable oldFactoryRootHash;
    bytes32 public immutable newRkpRootHash;
    bytes32 public immutable revocationSnapshotSha256;

    struct Record {
        bytes32 parentHash;
        bytes32 serialHash;
        bytes32 rootSerialHash;
        uint64 notBefore;
        uint64 notAfter;
        bool oldFactoryRoot;
        bool exists;
    }

    mapping(bytes32 => Record) public tier2;
    mapping(bytes32 => Record) public tier1;
    mapping(bytes32 => bool) public revokedSerialHash;

    event Tier2Verified(bytes32 indexed certHash, bytes32 indexed rootHash);
    event Tier1Verified(bytes32 indexed certHash, bytes32 indexed tier2Hash);
    event SerialRevoked(bytes32 indexed serialHash);

    constructor(address operator_, bytes32 oldRoot_, bytes32 newRoot_,
                bytes32 snapshotSha256_) {
        if (operator_ == address(0) || oldRoot_ == 0 || snapshotSha256_ == 0
            || oldRoot_ == newRoot_) revert InvalidConfiguration();
        revocationOperator = operator_;
        oldFactoryRootHash = oldRoot_;
        newRkpRootHash = newRoot_;
        revocationSnapshotSha256 = snapshotSha256_;
    }

    function revokeSerial(bytes calldata serial) external {
        if (msg.sender != revocationOperator) revert Unauthorized();
        _revokeSerial(serial);
    }

    /// @notice Load a bounded slice of the selected public status snapshot.
    /// The operator must verify the complete snapshot digest and track all
    /// batch receipts; this contract cannot itself prove snapshot completeness.
    function revokeSerials(bytes[] calldata serials) external {
        if (msg.sender != revocationOperator) revert Unauthorized();
        if (serials.length == 0 || serials.length > MAX_REVOCATION_BATCH)
            revert InvalidChain();
        for (uint256 i; i < serials.length; i++) _revokeSerial(serials[i]);
    }

    function _revokeSerial(bytes calldata serial) private {
        if (serial.length == 0 || serial.length > 20) revert InvalidChain();
        bytes32 hash = keccak256(serial);
        revokedSerialHash[hash] = true;
        emit SerialRevoked(hash);
    }

    function registerTier2(bytes calldata childDer, bytes calldata rootDer)
        external returns (bytes32 hash)
    {
        hash = keccak256(childDer);
        if (tier2[hash].exists) revert InvalidChain();
        bytes32 rootHash = keccak256(rootDer);
        bool oldRoot = rootHash == oldFactoryRootHash;
        if (!oldRoot && (newRkpRootHash == 0 || rootHash != newRkpRootHash))
            revert InvalidChain();
        PixelX509CaV1.Certificate memory root = PixelX509CaV1.parse(rootDer);
        PixelX509CaV1.Certificate memory child = PixelX509CaV1.parse(childDer);
        if (root.pathLen < 2 || child.pathLen < 1
            || keccak256(root.subjectName) != keccak256(root.issuerName)
            || keccak256(child.issuerName) != keccak256(root.subjectName)
            || revokedSerialHash[keccak256(root.serial)]
            || revokedSerialHash[keccak256(child.serial)]
            || !_verify(child, root)) revert InvalidChain();
        (uint256 before_, uint256 after_) = PixelX509TimeV1.bounds(child.validity);
        if (!oldRoot && (!PixelX509TimeV1.validAt(root.validity, block.timestamp)
            || block.timestamp < before_ || block.timestamp > after_))
            revert InvalidChain();
        tier2[hash] = Record(rootHash, keccak256(child.serial),
            keccak256(root.serial), uint64(before_), uint64(after_), oldRoot, true);
        emit Tier2Verified(hash, rootHash);
    }

    function registerTier1(bytes calldata childDer, bytes calldata parentDer)
        external returns (bytes32 hash)
    {
        hash = keccak256(childDer);
        if (tier1[hash].exists) revert InvalidChain();
        bytes32 parentHash = keccak256(parentDer);
        if (!_usable(tier2[parentHash])) revert InvalidChain();
        PixelX509CaV1.Certificate memory parent = PixelX509CaV1.parse(parentDer);
        PixelX509CaV1.Certificate memory child = PixelX509CaV1.parse(childDer);
        if (parent.pathLen < 1 || keccak256(child.issuerName)
            != keccak256(parent.subjectName)
            || revokedSerialHash[keccak256(child.serial)]
            || !_verify(child, parent)) revert InvalidChain();
        (uint256 before_, uint256 after_) = PixelX509TimeV1.bounds(child.validity);
        if (!tier2[parentHash].oldFactoryRoot
            && (block.timestamp < before_ || block.timestamp > after_))
            revert InvalidChain();
        tier1[hash] = Record(parentHash, keccak256(child.serial),
            tier2[parentHash].rootSerialHash, uint64(before_), uint64(after_),
            tier2[parentHash].oldFactoryRoot, true);
        emit Tier1Verified(hash, parentHash);
    }

    function isTrustedTier1(bytes32 hash) external view returns (bool) {
        Record memory record = tier1[hash];
        return _usable(record) && _usable(tier2[record.parentHash]);
    }

    function oldFactoryTier1(bytes32 hash) external view returns (bool) {
        return tier1[hash].exists && tier1[hash].oldFactoryRoot;
    }

    function chainParents(bytes32 hash)
        external view returns (bytes32 tier2Hash, bytes32 rootHash)
    {
        tier2Hash = tier1[hash].parentHash;
        rootHash = tier2[tier2Hash].parentHash;
    }

    function isRevokedSerial(bytes calldata serial) external view returns (bool) {
        return revokedSerialHash[keccak256(serial)];
    }

    function _usable(Record memory record) private view returns (bool) {
        return record.exists && !revokedSerialHash[record.serialHash]
            && !revokedSerialHash[record.rootSerialHash]
            && (record.oldFactoryRoot || (block.timestamp >= record.notBefore
                && block.timestamp <= record.notAfter));
    }

    function _verify(PixelX509CaV1.Certificate memory child,
                     PixelX509CaV1.Certificate memory parent)
        private view returns (bool)
    {
        bytes32 digest = sha256(child.tbs);
        if (parent.keyKind == PixelX509CaV1.KeyKind.P256
            && child.signatureKind == PixelX509CaV1.SignatureKind.EcdsaSha256)
            return PixelP256V1.verify(digest, child.signature, parent.publicKey);
        if (parent.keyKind == PixelX509CaV1.KeyKind.P384
            && child.signatureKind == PixelX509CaV1.SignatureKind.EcdsaSha256)
            return PixelP384V1.verify(digest, child.signature, parent.publicKey);
        if (parent.keyKind == PixelX509CaV1.KeyKind.RSA
            && child.signatureKind == PixelX509CaV1.SignatureKind.RsaSha256)
            return PixelRsaSha256V1.verify(digest, child.signature, parent.publicKey);
        return false;
    }
}
