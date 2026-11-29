// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {IAdmissionV1} from "./IAdmissionV1.sol";

/// KMS-rooted app-id policy, not an assertion of full compose measurement.
/// Use only a reviewed workload/KMS policy and a NEW non-exported derived key.
contract DstackAdmissionV1 is IAdmissionV1 {
    address public immutable kmsRoot;
    bytes20 public immutable appId;
    bytes32 public immutable purposeHash;
    struct DstackProof {
        bytes32 messageHash;
        bytes messageSignature;
        bytes appSignature;
        bytes kmsSignature;
        bytes derivedCompressedPubkey;
        bytes appCompressedPubkey;
        string purpose;
    }
    constructor(address root, bytes20 approvedAppId, string memory purpose) {
        require(root != address(0) && approvedAppId != bytes20(0) && bytes(purpose).length > 0, "empty policy");
        kmsRoot = root;
        appId = approvedAppId;
        purposeHash = keccak256(bytes(purpose));
    }
    function verify(bytes32 expectedContext, bytes calldata proof) external view override returns (bytes32 subject) {
        require(proof.length <= 4096, "oversized proof");
        (bytes32 code, DstackProof memory p) = abi.decode(proof, (bytes32, DstackProof));
        require(code == bytes32(appId), "noncanonical/wrong app id");
        require(p.messageHash == expectedContext, "wrong context");
        require(keccak256(bytes(p.purpose)) == purposeHash, "wrong purpose");
        require(_verifyDstackChain(code, p), "bad chain");
        return keccak256(p.derivedCompressedPubkey);
    }
    function _verifyDstackChain(bytes32 _appId, DstackProof memory p) internal view returns (bool) {
        // Step 1: App signs "purpose:derivedPubkeyHex"
        address recoveredApp;
        {
            string memory derivedHex = _bytesToHex(p.derivedCompressedPubkey);
            bytes32 appMsgHash = keccak256(bytes(abi.encodePacked(p.purpose, ":", derivedHex)));
            recoveredApp = _recoverSigner(appMsgHash, p.appSignature);
        }

        // Step 2: KMS signs "dstack-kms-issued:" + bytes20(appId) + appPubkey
        {
            bytes32 kmsMsgHash = keccak256(abi.encodePacked(
                "dstack-kms-issued:", bytes20(_appId), p.appCompressedPubkey
            ));
            if (_recoverSigner(kmsMsgHash, p.kmsSignature) != kmsRoot) return false;
        }

        // Step 3: Derived key signs the message (EIP-191)
        {
            bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", p.messageHash));
            address messageSigner = _recoverSigner(ethHash, p.messageSignature);
            if (messageSigner != _compressedPubkeyToAddress(p.derivedCompressedPubkey)) return false;
        }

        // Step 4: App pubkey matches recovered app signer
        if (recoveredApp != _compressedPubkeyToAddress(p.appCompressedPubkey)) return false;

        return true;
    }

    function _recoverSigner(bytes32 hash, bytes memory sig) internal pure returns (address) {
        require(sig.length == 65, "bad sig len");
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (v < 27) v += 27;
        require(v == 27 || v == 28, "bad v");
        require(uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0 && uint256(s) != 0, "bad s");
        address signer = ecrecover(hash, v, r, s);
        require(signer != address(0), "invalid recovery");
        return signer;
    }

    function _compressedPubkeyToAddress(bytes memory pubkey) internal view returns (address) {
        require(pubkey.length == 33, "need compressed pubkey");
        uint8 prefix = uint8(pubkey[0]);
        require(prefix == 0x02 || prefix == 0x03, "invalid prefix");

        uint256 x;
        assembly { x := mload(add(pubkey, 33)) }

        uint256 p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
        require(x < p, "x out of range");
        uint256 y2 = addmod(mulmod(mulmod(x, x, p), x, p), 7, p);
        uint256 y = _modExp(y2, (p + 1) / 4, p);

        require(mulmod(y, y, p) == y2, "not on curve");
        if ((prefix == 0x02 && y % 2 != 0) || (prefix == 0x03 && y % 2 == 0)) {
            y = p - y;
        }

        bytes32 hash = keccak256(abi.encodePacked(x, y));
        return address(uint160(uint256(hash)));
    }

    function _modExp(uint256 base, uint256 exp, uint256 mod) internal view returns (uint256) {
        bytes memory input = abi.encodePacked(uint256(32), uint256(32), uint256(32), base, exp, mod);
        bytes memory output = new bytes(32);
        assembly {
            if iszero(staticcall(gas(), 0x05, add(input, 32), 192, add(output, 32), 32)) { revert(0, 0) }
        }
        return abi.decode(output, (uint256));
    }

    function _bytesToHex(bytes memory data) internal pure returns (string memory) {
        bytes memory alphabet = "0123456789abcdef";
        bytes memory str = new bytes(data.length * 2);
        for (uint i = 0; i < data.length; i++) {
            str[i*2] = alphabet[uint8(data[i] >> 4)];
            str[i*2+1] = alphabet[uint8(data[i] & 0x0f)];
        }
        return string(str);
    }
}
