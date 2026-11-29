// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IAdmissionV1} from "../application/IAdmissionV1.sol";

/// @notice KMS-rooted dstack derived-key admission for one application policy.
/// The KMS chain authenticates appId and the derived key, not an immutable
/// compose image. approvedComposeHash is the administrator's published policy
/// assumption; its enforcement by the KMS/update process requires external
/// evidence and cannot be inferred from these signatures alone.
contract DstackAdmissionV1 is IAdmissionV1 {
    uint256 private constant FIELD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 private constant HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    address public immutable application;
    address public immutable kmsRoot;
    bytes20 public immutable appId;
    bytes32 public immutable approvedComposeHash;

    struct Proof {
        bytes derivedCompressedPubkey;
        bytes appCompressedPubkey;
        bytes appSignature;
        bytes kmsSignature;
        bytes contextSignature;
    }

    error InvalidConfig();
    error WrongCaller();
    error InvalidProof();

    constructor(address application_, address kmsRoot_, bytes20 appId_, bytes32 approvedComposeHash_) {
        if (application_ == address(0) || kmsRoot_ == address(0) || appId_ == 0 || approvedComposeHash_ == 0)
            revert InvalidConfig();
        application = application_;
        kmsRoot = kmsRoot_;
        appId = appId_;
        approvedComposeHash = approvedComposeHash_;
    }

    function verify(bytes32 expectedContext, bytes calldata proof) external view returns (bytes32 subject) {
        if (msg.sender != application) revert WrongCaller();
        if (expectedContext == 0 || proof.length > 4096) revert InvalidProof();
        Proof memory p = abi.decode(proof, (Proof));
        address derived = _address(p.derivedCompressedPubkey);
        address app = _address(p.appCompressedPubkey);
        if (_recover(keccak256(abi.encodePacked("ethereum:", _hex(p.derivedCompressedPubkey))), p.appSignature) != app)
            revert InvalidProof();
        if (_recover(keccak256(abi.encodePacked("dstack-kms-issued:", appId, p.appCompressedPubkey)), p.kmsSignature) != kmsRoot)
            revert InvalidProof();
        bytes32 signedContext = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", expectedContext));
        if (_recover(signedContext, p.contextSignature) != derived) revert InvalidProof();
        subject = keccak256(p.derivedCompressedPubkey);
    }

    function _recover(bytes32 digest, bytes memory sig) private pure returns (address signer) {
        if (sig.length != 65) revert InvalidProof();
        bytes32 r; bytes32 s; uint8 v;
        assembly { r := mload(add(sig, 32)) s := mload(add(sig, 64)) v := byte(0, mload(add(sig, 96))) }
        if (v < 27) v += 27;
        if ((v != 27 && v != 28) || uint256(r) == 0 || uint256(s) == 0 || uint256(s) > HALF_ORDER)
            revert InvalidProof();
        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidProof();
    }

    function _address(bytes memory compressed) private view returns (address) {
        if (compressed.length != 33 || (compressed[0] != 0x02 && compressed[0] != 0x03)) revert InvalidProof();
        uint256 x;
        assembly { x := mload(add(compressed, 33)) }
        if (x >= FIELD) revert InvalidProof();
        uint256 y2 = addmod(mulmod(mulmod(x, x, FIELD), x, FIELD), 7, FIELD);
        bytes memory input = abi.encode(uint256(32), uint256(32), uint256(32), y2, (FIELD + 1) / 4, FIELD);
        bytes memory output = new bytes(32);
        bool ok;
        assembly { ok := staticcall(gas(), 5, add(input, 32), 192, add(output, 32), 32) }
        if (!ok) revert InvalidProof();
        uint256 y = abi.decode(output, (uint256));
        if (y >= FIELD || mulmod(y, y, FIELD) != y2) revert InvalidProof();
        if ((y & 1) != (uint8(compressed[0]) & 1)) y = FIELD - y;
        if (y >= FIELD || (y & 1) != (uint8(compressed[0]) & 1)) revert InvalidProof();
        return address(uint160(uint256(keccak256(abi.encodePacked(x, y)))));
    }

    function _hex(bytes memory value) private pure returns (bytes memory result) {
        bytes memory alphabet = "0123456789abcdef";
        result = new bytes(value.length * 2);
        for (uint256 i; i < value.length; i++) {
            result[i * 2] = alphabet[uint8(value[i]) >> 4];
            result[i * 2 + 1] = alphabet[uint8(value[i]) & 15];
        }
    }
}
