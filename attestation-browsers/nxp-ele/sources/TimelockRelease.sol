// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TrustRoots} from "./TrustRoots.sol";

interface IELEVerifier {
    function verifyCertChain(bytes calldata deviceCert, bytes32 pinnedRoot) external view returns (bytes memory pubkey);
}

interface IBLSVerifier {
    function verify(bytes calldata pubkey, uint64 round, bytes calldata sigma) external view returns (bool);
}

contract TimelockRelease {
    TrustRoots public immutable trustRoots;
    IELEVerifier public immutable eleVerifier;
    IBLSVerifier public immutable blsVerifier;

    address public governor;
    bytes public pinnedBLSPubkey;
    bytes32 public pinnedBLSPubkeyId;

    mapping(uint64 => bytes) public sigma;
    mapping(uint64 => uint64) public releasedAt;

    struct ReleaseBundle {
        uint64 round;
        bytes sigmaT;
        bytes32 pkId;
        bytes attestation;
        bytes32 firmwareHash;
        bytes1 lifecycle;
        bytes deviceCert;
        bytes32 pinnedRoot;
        bytes deviceSig;
    }

    bytes1 public constant LIFECYCLE_OEM_CLOSED = 0x40;

    event BLSPubkeyPinned(bytes32 indexed pkId);
    event Released(uint64 indexed round, bytes sigmaT);
    event GovernorTransferred(address indexed from, address indexed to);

    error NotGovernor();
    error AlreadyReleased();
    error NotYet();
    error LifecycleNotClosed();
    error FirmwareNotApproved();
    error RootNotPinned();
    error WrongPubkey();
    error BadBLSSig();
    error BadDeviceSig();

    modifier onlyGovernor() {
        if (msg.sender != governor) revert NotGovernor();
        _;
    }

    constructor(TrustRoots trustRoots_, IELEVerifier eleVerifier_, IBLSVerifier blsVerifier_, address governor_) {
        trustRoots = trustRoots_;
        eleVerifier = eleVerifier_;
        blsVerifier = blsVerifier_;
        governor = governor_;
    }

    function transferGovernor(address next) external onlyGovernor {
        emit GovernorTransferred(governor, next);
        governor = next;
    }

    function pinBLSPubkey(bytes calldata pk) external onlyGovernor {
        pinnedBLSPubkey = pk;
        pinnedBLSPubkeyId = keccak256(pk);
        emit BLSPubkeyPinned(pinnedBLSPubkeyId);
    }

    function releaseRound(ReleaseBundle calldata b) external {
        if (sigma[b.round].length != 0) revert AlreadyReleased();
        if (block.timestamp < b.round) revert NotYet();
        if (b.lifecycle != LIFECYCLE_OEM_CLOSED) revert LifecycleNotClosed();
        if (!trustRoots.isFirmwareApproved(b.firmwareHash)) revert FirmwareNotApproved();
        if (!trustRoots.isRootPinned(b.pinnedRoot)) revert RootNotPinned();
        if (b.pkId != pinnedBLSPubkeyId) revert WrongPubkey();

        bytes memory devicePubkey = eleVerifier.verifyCertChain(b.deviceCert, b.pinnedRoot);

        bytes32 envelope = keccak256(
            abi.encode(b.round, keccak256(b.sigmaT), b.pkId, keccak256(b.attestation), b.firmwareHash, b.lifecycle)
        );
        if (!_verifyDeviceSig(devicePubkey, envelope, b.deviceSig)) revert BadDeviceSig();

        if (!blsVerifier.verify(pinnedBLSPubkey, b.round, b.sigmaT)) revert BadBLSSig();

        sigma[b.round] = b.sigmaT;
        releasedAt[b.round] = uint64(block.timestamp);
        emit Released(b.round, b.sigmaT);
    }

    function isReleased(uint64 round) external view returns (bool) {
        return sigma[round].length != 0;
    }

    function _verifyDeviceSig(bytes memory pubkey, bytes32 digest, bytes memory sig) internal pure returns (bool) {
        require(sig.length == 65, "sig length");
        require(pubkey.length == 64, "pubkey length");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        address recovered = ecrecover(digest, v, r, s);
        address expected = address(uint160(uint256(keccak256(pubkey))));
        return recovered == expected && recovered != address(0);
    }
}
