// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {IVerifier} from "../IVerifier.sol";
import {X509} from "./lib/X509.sol";
import {DER} from "./lib/DER.sol";

/// @notice Silicon Labs SE certificate and PSA IAT verifier for the observed
/// SiMG301 P-256 / ES256 profile. Proof fields are untrusted; the contract
/// derives the device key from the leaf and codeId from the signed CBOR payload.
/// An existing SilabsVerifier deployment is NOT upgraded by this contract.
contract SilabsVerifierStrict is IVerifier {
    address constant P256_VERIFY = address(0x100);
    bytes constant SIG_PREFIX = hex"846a5369676e61747572653143a1012640";
    bytes32 constant AROT = keccak256("ARoT");
    bytes32 constant PROT = keccak256("PRoT");

    mapping(bytes32 => bool) public allowedRootFingerprints;
    mapping(uint32 => bool) public allowedLifecycle;
    address public owner;
    bool public frozen;

    error NotOwner();
    error Frozen();
    error RootNotAllowed();
    error InvalidCertificate();
    error InvalidToken();
    error MissingARoT();
    error LifecycleNotAllowed(uint32 lifecycle);

    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }

    constructor(bytes32[] memory roots) {
        owner = msg.sender;
        for (uint256 i; i < roots.length; i++) allowedRootFingerprints[roots[i]] = true;
    }

    function addRoot(bytes32 fingerprint) external onlyOwner {
        if (frozen) revert Frozen();
        allowedRootFingerprints[fingerprint] = true;
    }
    function removeRoot(bytes32 fingerprint) external onlyOwner {
        if (frozen) revert Frozen();
        allowedRootFingerprints[fingerprint] = false;
    }
    function setAllowedLifecycle(uint32 lifecycle, bool allowed) external onlyOwner {
        if (frozen) revert Frozen();
        allowedLifecycle[lifecycle] = allowed;
    }
    function freezePolicy() external onlyOwner { frozen = true; }

    /// @param proof ABI encoding of (leaf DER, Batch DER, Factory DER, Root DER,
    ///             signed EAT payload CBOR, raw 64-byte COSE ES256 signature).
    ///             COSE protected headers are fixed to {1: -7} (ES256).
    function verify(bytes calldata proof) external view returns (bytes32, bytes memory, bytes memory) {
        return _verify(proof);
    }

    function verifyAndCache(bytes calldata proof) external returns (bytes32, bytes memory, bytes memory) {
        return _verify(proof);
    }

    function _verify(bytes calldata proof) internal view returns (bytes32 codeId, bytes memory pubkey, bytes memory userData) {
        (bytes memory leaf, bytes memory batch, bytes memory factory, bytes memory root,
         bytes memory payload, bytes memory tokenSig) = abi.decode(proof, (bytes, bytes, bytes, bytes, bytes, bytes));
        if (!allowedRootFingerprints[sha256(root)]) revert RootNotAllowed();
        _verifyCert(factory, root);
        _verifyCert(batch, factory);
        _verifyCert(leaf, batch);
        pubkey = _certKey(leaf);
        if (tokenSig.length != 64) revert InvalidToken();
        bytes memory payloadHead = _bstrHead(payload.length);
        bytes32 digest = sha256(abi.encodePacked(SIG_PREFIX, payloadHead, payload));
        if (!_verifyP256(digest, _word(tokenSig, 0), _word(tokenSig, 32), pubkey)) revert InvalidToken();
        (bytes32 ar,, bool hasAr,, bytes memory nonce, uint32 lifecycle) = _claims(payload);
        if (!hasAr) revert MissingARoT();
        if (!allowedLifecycle[lifecycle]) revert LifecycleNotAllowed(lifecycle);
        codeId = ar;
        userData = abi.encode(nonce, lifecycle);
    }

    function _verifyCert(bytes memory child, bytes memory parent) internal view {
        if (X509.sigAlgo(child) != X509.SigAlgo.EcdsaSha256) revert InvalidCertificate();
        (uint256 off, uint256 len) = X509.sigContent(child);
        (bytes memory rb, bytes memory sb) = X509.parseEcdsaSig(child, off, len);
        if (!_verifyP256(X509.sha256TBS(child), _uint(rb), _uint(sb), _certKey(parent))) revert InvalidCertificate();
    }

    function _certKey(bytes memory cert) internal pure returns (bytes memory key) {
        (X509.PubkeyAlgo algo, uint256 off, uint256 len) = X509.spki(cert);
        if (algo != X509.PubkeyAlgo.EcdsaP256 || len != 65 || cert[off] != 0x04) revert InvalidCertificate();
        key = DER.slice(cert, off, 65);
    }

    function _verifyP256(bytes32 digest, bytes32 r, bytes32 s, bytes memory key) internal view returns (bool) {
        bytes32 x = _word(key, 1);
        bytes32 y = _word(key, 33);
        (bool ok, bytes memory result) = P256_VERIFY.staticcall(abi.encodePacked(digest, r, s, x, y));
        return ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    function _word(bytes memory b, uint256 off) internal pure returns (bytes32 w) {
        if (off + 32 > b.length) revert InvalidToken();
        assembly { w := mload(add(add(b, 32), off)) }
    }

    function _uint(bytes memory b) internal pure returns (bytes32 n) {
        if (b.length == 0 || b.length > 33) revert InvalidCertificate();
        if (b.length == 33 && b[0] != 0) revert InvalidCertificate();
        uint256 start = b.length == 33 ? 1 : 0;
        for (uint256 i = start; i < b.length; i++) n = bytes32((uint256(n) << 8) | uint8(b[i]));
    }

    function _bstrHead(uint256 n) internal pure returns (bytes memory) {
        if (n < 24) return abi.encodePacked(bytes1(uint8(0x40 + n)));
        if (n <= 255) return abi.encodePacked(hex"58", bytes1(uint8(n)));
        if (n <= 65535) return abi.encodePacked(hex"59", bytes2(uint16(n)));
        revert InvalidToken();
    }

    // Bounded, definite-length CBOR. Unknown PSA claims are skipped; duplicate
    // relevant claims and duplicate ARoT/PRoT measurements are rejected.
    function _head(bytes memory b, uint256 p) internal pure returns (uint8 major, uint256 n, uint256 next) {
        if (p >= b.length) revert InvalidToken();
        uint8 h = uint8(b[p++]); major = h >> 5; uint8 ai = h & 31;
        if (ai < 24) return (major, ai, p);
        uint256 k;
        if (ai == 24) k = 1;
        else if (ai == 25) k = 2;
        else if (ai == 26) k = 4;
        else revert InvalidToken();
        if (p + k > b.length) revert InvalidToken();
        for (uint256 i; i < k; i++) n = (n << 8) | uint8(b[p+i]);
        if (n < 24 || (k == 2 && n <= 255) || (k == 4 && n <= 65535)) revert InvalidToken();
        return (major, n, p+k);
    }

    function _skip(bytes memory b, uint256 p, uint256 depth) internal pure returns (uint256) {
        if (depth > 8) revert InvalidToken();
        (uint8 major, uint256 n, uint256 q) = _head(b, p);
        if (major == 0 || major == 1 || major == 7) return q;
        if (major == 2 || major == 3) { if (q+n > b.length) revert InvalidToken(); return q+n; }
        if (major == 4 || major == 5) {
            uint256 count = major == 5 ? n * 2 : n;
            if (count > 64) revert InvalidToken();
            for (uint256 i; i < count; i++) q = _skip(b, q, depth+1);
            return q;
        }
        revert InvalidToken();
    }

    function _signedKey(bytes memory b, uint256 p) internal pure returns (int256 key, uint256 next) {
        (uint8 major, uint256 n, uint256 q) = _head(b, p);
        if (major > 1 || n > type(uint32).max) revert InvalidToken();
        key = major == 0 ? int256(n) : -1-int256(n);
        next = q;
    }

    function _bytes(bytes memory b, uint256 p, uint8 want) internal pure returns (bytes memory value, uint256 next) {
        (uint8 major, uint256 n, uint256 q) = _head(b, p);
        if (major != want || q+n > b.length) revert InvalidToken();
        value = DER.slice(b, q, n); next = q+n;
    }

    function _claims(bytes memory b) internal pure returns (bytes32 ar, bytes32 pr, bool hasAr, bool hasPr, bytes memory nonce, uint32 lifecycle) {
        (uint8 major, uint256 count, uint256 p) = _head(b, 0);
        if (major != 5 || count > 32) revert InvalidToken();
        bool seenNonce; bool seenSw; bool seenLifecycle;
        for (uint256 i; i < count; i++) {
            (int256 key, uint256 q) = _signedKey(b, p); p = q;
            if (key == -75008) {
                if (seenNonce) revert InvalidToken(); seenNonce = true;
                (nonce, p) = _bytes(b, p, 2);
                if (nonce.length != 32 && nonce.length != 48 && nonce.length != 64) revert InvalidToken();
            } else if (key == -75002) {
                if (seenLifecycle) revert InvalidToken(); seenLifecycle = true;
                (uint8 kind, uint256 value, uint256 next) = _head(b, p);
                if (kind != 0 || value > type(uint32).max) revert InvalidToken();
                lifecycle = uint32(value); p = next;
            } else if (key == -75006) {
                if (seenSw) revert InvalidToken(); seenSw = true;
                (ar, pr, hasAr, hasPr, p) = _components(b, p);
            } else p = _skip(b, p, 0);
        }
        if (!seenNonce || !seenSw || !seenLifecycle || p != b.length) revert InvalidToken();
    }

    function _components(bytes memory b, uint256 p) internal pure returns (bytes32 ar, bytes32 pr, bool hasAr, bool hasPr, uint256 next) {
        (uint8 major, uint256 count, uint256 q) = _head(b, p);
        if (major != 4 || count > 8) revert InvalidToken(); p = q;
        for (uint256 i; i < count; i++) {
            (uint8 m, uint256 fields, uint256 r) = _head(b, p);
            if (m != 5 || fields > 12) revert InvalidToken(); p = r;
            bytes32 name; bytes32 hash; bool seenName; bool seenHash;
            for (uint256 j; j < fields; j++) {
                (int256 key, uint256 s) = _signedKey(b, p); p = s;
                if (key == 1) {
                    if (seenName) revert InvalidToken(); seenName = true;
                    bytes memory v; (v,p) = _bytes(b,p,3); name = keccak256(v);
                } else if (key == 2) {
                    if (seenHash) revert InvalidToken(); seenHash = true;
                    bytes memory v; (v,p) = _bytes(b,p,2);
                    if (v.length != 32) revert InvalidToken(); hash = _word(v,0);
                } else p = _skip(b,p,0);
            }
            if (name == AROT && seenName && seenHash) {
                if (hasAr) revert InvalidToken(); hasAr = true; ar = hash;
            } else if (name == PROT && seenName && seenHash) {
                if (hasPr) revert InvalidToken(); hasPr = true; pr = hash;
            }
        }
        next = p;
    }
}
