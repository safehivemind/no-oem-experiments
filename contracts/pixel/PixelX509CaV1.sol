// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelDerV1} from "./PixelDerV1.sol";

/// @notice Strict X.509 CA certificate extraction for Google-attestation chains.
/// This parses signed fields and required CA extensions. It does not itself
/// verify a certificate's signature or decide whether its root is trusted.
library PixelX509CaV1 {
    error InvalidCa();

    bytes constant EC_P256 = hex"301306072a8648ce3d020106082a8648ce3d030107";
    bytes constant EC_P384 = hex"301006072a8648ce3d020106052b81040022";
    bytes constant RSA = hex"300d06092a864886f70d0101010500";
    bytes constant ECDSA_SHA256 = hex"300a06082a8648ce3d040302";
    bytes constant RSA_SHA256 = hex"300d06092a864886f70d01010b0500";
    bytes constant BASIC_CONSTRAINTS_OID = hex"0603551d13";
    bytes constant KEY_USAGE_OID = hex"0603551d0f";

    enum KeyKind { None, P256, P384, RSA }
    enum SignatureKind { None, EcdsaSha256, RsaSha256 }

    struct Certificate {
        bytes tbs;
        bytes signature;
        bytes publicKey;
        bytes issuerName;
        bytes subjectName;
        bytes validity;
        bytes serial;
        uint256 pathLen;
        KeyKind keyKind;
        SignatureKind signatureKind;
    }

    function parse(bytes memory cert) internal pure returns (Certificate memory out) {
        PixelDerV1.Tlv memory outer = PixelDerV1.exact(cert, 0x30);
        uint256 cur = outer.start;
        PixelDerV1.Tlv memory tbs = PixelDerV1.child(cert, outer, cur);
        if (tbs.tag != 0x30) revert InvalidCa();
        out.tbs = PixelDerV1.slice(cert, cur, tbs.end);
        cur = tbs.end;
        PixelDerV1.Tlv memory algorithm = PixelDerV1.child(cert, outer, cur);
        if (algorithm.tag != 0x30) revert InvalidCa();
        bytes memory signatureAlgorithm = PixelDerV1.slice(cert, cur, algorithm.end);
        out.signatureKind = _signatureKind(signatureAlgorithm);
        cur = algorithm.end;
        PixelDerV1.Tlv memory signature = PixelDerV1.child(cert, outer, cur);
        if (signature.tag != 0x03 || signature.end != outer.end
            || signature.start >= signature.end || cert[signature.start] != 0)
            revert InvalidCa();
        out.signature = PixelDerV1.slice(cert, signature.start + 1, signature.end);

        cur = tbs.start;
        PixelDerV1.Tlv memory version = PixelDerV1.child(cert, tbs, cur);
        if (version.tag != 0xa0) revert InvalidCa();
        PixelDerV1.Tlv memory versionNumber = PixelDerV1.child(cert, version, version.start);
        if (versionNumber.tag != 0x02 || versionNumber.end != version.end
            || versionNumber.end != versionNumber.start + 1
            || cert[versionNumber.start] != 0x02) revert InvalidCa();
        cur = version.end;
        PixelDerV1.Tlv memory serial = PixelDerV1.child(cert, tbs, cur);
        if (serial.tag != 0x02 || serial.end == serial.start
            || serial.end - serial.start > 21) revert InvalidCa();
        uint256 serialStart = serial.start;
        if (cert[serialStart] == 0) {
            if (serialStart + 1 == serial.end
                || (uint8(cert[serialStart + 1]) & 0x80) == 0)
                revert InvalidCa();
            serialStart++;
        } else if ((uint8(cert[serialStart]) & 0x80) != 0) {
            revert InvalidCa();
        }
        if (serial.end - serialStart > 20) revert InvalidCa();
        out.serial = PixelDerV1.slice(cert, serialStart, serial.end);
        cur = serial.end;
        PixelDerV1.Tlv memory tbsAlgorithm = PixelDerV1.child(cert, tbs, cur);
        if (tbsAlgorithm.tag != 0x30 || keccak256(signatureAlgorithm)
            != keccak256(PixelDerV1.slice(cert, cur, tbsAlgorithm.end)))
            revert InvalidCa();
        cur = tbsAlgorithm.end;
        PixelDerV1.Tlv memory issuer = PixelDerV1.child(cert, tbs, cur);
        if (issuer.tag != 0x30) revert InvalidCa();
        out.issuerName = PixelDerV1.slice(cert, cur, issuer.end);
        cur = issuer.end;
        PixelDerV1.Tlv memory validity = PixelDerV1.child(cert, tbs, cur);
        if (validity.tag != 0x30) revert InvalidCa();
        out.validity = PixelDerV1.slice(cert, cur, validity.end);
        cur = validity.end;
        PixelDerV1.Tlv memory subject = PixelDerV1.child(cert, tbs, cur);
        if (subject.tag != 0x30) revert InvalidCa();
        out.subjectName = PixelDerV1.slice(cert, cur, subject.end);
        cur = subject.end;
        PixelDerV1.Tlv memory spki = PixelDerV1.child(cert, tbs, cur);
        if (spki.tag != 0x30) revert InvalidCa();
        _spki(cert, spki, out);
        cur = spki.end;
        PixelDerV1.Tlv memory extensions = PixelDerV1.child(cert, tbs, cur);
        if (extensions.tag != 0xa3 || extensions.end != tbs.end)
            revert InvalidCa();
        out.pathLen = _extensions(cert, extensions);
    }

    function _signatureKind(bytes memory algorithm)
        private pure returns (SignatureKind)
    {
        bytes32 hash = keccak256(algorithm);
        if (hash == keccak256(ECDSA_SHA256)) return SignatureKind.EcdsaSha256;
        if (hash == keccak256(RSA_SHA256)) return SignatureKind.RsaSha256;
        revert InvalidCa();
    }

    function _spki(bytes memory cert, PixelDerV1.Tlv memory spki,
                   Certificate memory out) private pure {
        uint256 cur = spki.start;
        PixelDerV1.Tlv memory algorithm = PixelDerV1.child(cert, spki, cur);
        if (algorithm.tag != 0x30) revert InvalidCa();
        bytes32 hash = keccak256(PixelDerV1.slice(cert, cur, algorithm.end));
        if (hash == keccak256(EC_P256)) out.keyKind = KeyKind.P256;
        else if (hash == keccak256(EC_P384)) out.keyKind = KeyKind.P384;
        else if (hash == keccak256(RSA)) out.keyKind = KeyKind.RSA;
        else revert InvalidCa();
        cur = algorithm.end;
        PixelDerV1.Tlv memory bits = PixelDerV1.child(cert, spki, cur);
        if (bits.tag != 0x03 || bits.end != spki.end
            || bits.start >= bits.end || cert[bits.start] != 0)
            revert InvalidCa();
        out.publicKey = PixelDerV1.slice(cert, bits.start + 1, bits.end);
        if (out.keyKind == KeyKind.P256
            && (out.publicKey.length != 65 || out.publicKey[0] != 0x04))
            revert InvalidCa();
        if (out.keyKind == KeyKind.P384
            && (out.publicKey.length != 97 || out.publicKey[0] != 0x04))
            revert InvalidCa();
        if (out.keyKind == KeyKind.RSA) {
            PixelDerV1.Tlv memory key = PixelDerV1.exact(out.publicKey, 0x30);
            PixelDerV1.Tlv memory modulus = PixelDerV1.child(out.publicKey, key, key.start);
            PixelDerV1.Tlv memory exponent = PixelDerV1.child(out.publicKey, key, modulus.end);
            if (modulus.tag != 0x02 || exponent.tag != 0x02
                || exponent.end != key.end) revert InvalidCa();
        }
    }

    function _extensions(bytes memory cert, PixelDerV1.Tlv memory wrapper)
        private pure returns (uint256 pathLen) {
        pathLen = type(uint256).max;
        PixelDerV1.Tlv memory list = PixelDerV1.child(cert, wrapper, wrapper.start);
        if (list.tag != 0x30 || list.end != wrapper.end) revert InvalidCa();
        bool basicFound;
        bool usageFound;
        uint256 cur = list.start;
        while (cur < list.end) {
            PixelDerV1.Tlv memory ext = PixelDerV1.child(cert, list, cur);
            if (ext.tag != 0x30) revert InvalidCa();
            PixelDerV1.Tlv memory oid = PixelDerV1.child(cert, ext, ext.start);
            if (oid.tag != 0x06) revert InvalidCa();
            bytes32 id = keccak256(PixelDerV1.slice(cert, ext.start, oid.end));
            uint256 at = oid.end;
            bool critical;
            PixelDerV1.Tlv memory value = PixelDerV1.child(cert, ext, at);
            if (value.tag == 0x01) {
                if (value.end != value.start + 1 || cert[value.start] != 0xff)
                    revert InvalidCa();
                critical = true;
                at = value.end;
                value = PixelDerV1.child(cert, ext, at);
            }
            if (value.tag != 0x04 || value.end != ext.end)
                revert InvalidCa();
            bytes memory raw = PixelDerV1.slice(cert, value.start, value.end);
            if (id == keccak256(BASIC_CONSTRAINTS_OID)) {
                if (basicFound || !critical) revert InvalidCa();
                basicFound = true;
                pathLen = _basicConstraints(raw);
            } else if (id == keccak256(KEY_USAGE_OID)) {
                if (usageFound || !critical) revert InvalidCa();
                usageFound = true;
                _keyUsage(raw);
            } else if (critical) {
                revert InvalidCa();
            }
            cur = ext.end;
        }
        if (!basicFound || !usageFound || cur != list.end) revert InvalidCa();
    }

    function _basicConstraints(bytes memory raw) private pure returns (uint256 pathLen) {
        pathLen = type(uint256).max;
        PixelDerV1.Tlv memory seq = PixelDerV1.exact(raw, 0x30);
        PixelDerV1.Tlv memory ca = PixelDerV1.child(raw, seq, seq.start);
        if (ca.tag != 0x01 || ca.end != ca.start + 1 || raw[ca.start] != 0xff)
            revert InvalidCa();
        if (ca.end < seq.end) {
            PixelDerV1.Tlv memory pathField = PixelDerV1.child(raw, seq, ca.end);
            if (pathField.tag != 0x02 || pathField.end != seq.end
                || pathField.end == pathField.start || pathField.end - pathField.start > 2)
                revert InvalidCa();
            if ((uint8(raw[pathField.start]) & 0x80) != 0
                || (pathField.end == pathField.start + 2
                    && raw[pathField.start] == 0
                    && (uint8(raw[pathField.start + 1]) & 0x80) == 0))
                revert InvalidCa();
            uint256 decoded;
            for (uint256 i = pathField.start; i < pathField.end; i++)
                decoded = (decoded << 8) | uint8(raw[i]);
            return decoded;
        }
    }

    function _keyUsage(bytes memory raw) private pure {
        PixelDerV1.Tlv memory bits = PixelDerV1.exact(raw, 0x03);
        if (bits.end < bits.start + 2 || uint8(raw[bits.start]) > 7
            || (uint8(raw[bits.start + 1]) & 0x04) == 0)
            revert InvalidCa(); // keyCertSign bit 5
        uint8 unused = uint8(raw[bits.start]);
        if (unused != 0 && (uint8(raw[bits.end - 1]) & ((uint8(1) << unused) - 1)) != 0)
            revert InvalidCa();
    }

}
