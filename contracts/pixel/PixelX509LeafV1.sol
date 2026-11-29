// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelDerV1} from "./PixelDerV1.sol";

/// @notice Strict extraction of the signed Android attestation leaf fields.
/// Parsing a leaf is not authentication: chain signatures and the Google root
/// must be checked separately before any returned field can be trusted.
library PixelX509LeafV1 {
    error InvalidCertificate();

    bytes constant EC_P256_ALGORITHM =
        hex"301306072a8648ce3d020106082a8648ce3d030107";
    bytes constant ECDSA_SHA256_ALGORITHM = hex"300a06082a8648ce3d040302";
    bytes constant ATTEST_OID = hex"060a2b06010401d679020111";
    bytes constant BASIC_CONSTRAINTS_OID = hex"0603551d13";
    bytes constant KEY_USAGE_OID = hex"0603551d0f";

    struct Leaf {
        bytes tbs;
        bytes signatureDer;
        bytes publicPoint;
        bytes attestation;
        bytes issuerName;
        bytes subjectName;
        bytes validity;
        bytes serial;
        bytes signatureAlgorithm;
        bool digitalSignature;
    }

    function parse(bytes memory cert) internal pure returns (Leaf memory leaf) {
        PixelDerV1.Tlv memory outer = PixelDerV1.exact(cert, 0x30);
        uint256 cur = outer.start;
        PixelDerV1.Tlv memory tbs = PixelDerV1.child(cert, outer, cur);
        if (tbs.tag != 0x30) revert InvalidCertificate();
        uint256 tbsStart = cur;
        cur = tbs.end;
        PixelDerV1.Tlv memory outerAlgorithm = PixelDerV1.child(cert, outer, cur);
        if (outerAlgorithm.tag != 0x30) revert InvalidCertificate();
        leaf.signatureAlgorithm = PixelDerV1.slice(cert, cur, outerAlgorithm.end);
        if (keccak256(leaf.signatureAlgorithm) != keccak256(ECDSA_SHA256_ALGORITHM))
            revert InvalidCertificate();
        cur = outerAlgorithm.end;
        PixelDerV1.Tlv memory signature = PixelDerV1.child(cert, outer, cur);
        if (signature.tag != 0x03 || signature.start >= signature.end
            || cert[signature.start] != 0x00 || signature.end != outer.end)
            revert InvalidCertificate();
        leaf.signatureDer = PixelDerV1.slice(cert, signature.start + 1, signature.end);
        leaf.tbs = PixelDerV1.slice(cert, tbsStart, tbs.end);

        cur = tbs.start;
        PixelDerV1.Tlv memory version = PixelDerV1.child(cert, tbs, cur);
        if (version.tag != 0xa0) revert InvalidCertificate();
        PixelDerV1.Tlv memory versionNumber = PixelDerV1.child(cert, version, version.start);
        if (versionNumber.tag != 0x02 || versionNumber.end != version.end
            || versionNumber.end != versionNumber.start + 1
            || cert[versionNumber.start] != 0x02) revert InvalidCertificate();
        cur = version.end;
        PixelDerV1.Tlv memory serial = PixelDerV1.child(cert, tbs, cur);
        if (serial.tag != 0x02 || serial.end == serial.start
            || serial.end - serial.start > 21) revert InvalidCertificate();
        uint256 serialStart = serial.start;
        if (cert[serialStart] == 0) {
            if (serialStart + 1 == serial.end
                || (uint8(cert[serialStart + 1]) & 0x80) == 0)
                revert InvalidCertificate();
            serialStart++;
        } else if ((uint8(cert[serialStart]) & 0x80) != 0) {
            revert InvalidCertificate();
        }
        if (serial.end - serialStart > 20) revert InvalidCertificate();
        leaf.serial = PixelDerV1.slice(cert, serialStart, serial.end);
        cur = serial.end;
        PixelDerV1.Tlv memory tbsAlgorithm = PixelDerV1.child(cert, tbs, cur);
        if (tbsAlgorithm.tag != 0x30 || keccak256(leaf.signatureAlgorithm)
            != keccak256(PixelDerV1.slice(cert, cur, tbsAlgorithm.end)))
            revert InvalidCertificate();
        cur = tbsAlgorithm.end;
        PixelDerV1.Tlv memory issuer = PixelDerV1.child(cert, tbs, cur);
        if (issuer.tag != 0x30) revert InvalidCertificate();
        leaf.issuerName = PixelDerV1.slice(cert, cur, issuer.end);
        cur = issuer.end;
        PixelDerV1.Tlv memory validity = PixelDerV1.child(cert, tbs, cur);
        if (validity.tag != 0x30) revert InvalidCertificate();
        leaf.validity = PixelDerV1.slice(cert, cur, validity.end);
        cur = validity.end;
        PixelDerV1.Tlv memory subject = PixelDerV1.child(cert, tbs, cur);
        if (subject.tag != 0x30) revert InvalidCertificate();
        leaf.subjectName = PixelDerV1.slice(cert, cur, subject.end);
        cur = subject.end;
        PixelDerV1.Tlv memory spki = PixelDerV1.child(cert, tbs, cur);
        if (spki.tag != 0x30) revert InvalidCertificate();
        _parseSpki(cert, spki, leaf);
        cur = spki.end;
        PixelDerV1.Tlv memory extensions = PixelDerV1.child(cert, tbs, cur);
        if (extensions.tag != 0xa3 || extensions.end != tbs.end)
            revert InvalidCertificate();
        _parseExtensions(cert, extensions, leaf);
        if (leaf.attestation.length == 0) revert InvalidCertificate();
    }

    function _parseSpki(bytes memory cert, PixelDerV1.Tlv memory spki,
                        Leaf memory leaf) private pure {
        uint256 cur = spki.start;
        PixelDerV1.Tlv memory algorithm = PixelDerV1.child(cert, spki, cur);
        if (algorithm.tag != 0x30 || keccak256(EC_P256_ALGORITHM)
            != keccak256(PixelDerV1.slice(cert, cur, algorithm.end)))
            revert InvalidCertificate();
        cur = algorithm.end;
        PixelDerV1.Tlv memory bits = PixelDerV1.child(cert, spki, cur);
        if (bits.tag != 0x03 || bits.end != spki.end
            || bits.end != bits.start + 66 || cert[bits.start] != 0
            || cert[bits.start + 1] != 0x04) revert InvalidCertificate();
        leaf.publicPoint = PixelDerV1.slice(cert, bits.start + 1, bits.end);
    }

    function _parseExtensions(bytes memory cert, PixelDerV1.Tlv memory wrapper,
                              Leaf memory leaf) private pure {
        PixelDerV1.Tlv memory list = PixelDerV1.child(cert, wrapper, wrapper.start);
        if (list.tag != 0x30 || list.end != wrapper.end) revert InvalidCertificate();
        uint256 cur = list.start;
        bool usageFound;
        bool basicFound;
        while (cur < list.end) {
            PixelDerV1.Tlv memory extension = PixelDerV1.child(cert, list, cur);
            if (extension.tag != 0x30) revert InvalidCertificate();
            PixelDerV1.Tlv memory oid = PixelDerV1.child(cert, extension, extension.start);
            if (oid.tag != 0x06) revert InvalidCertificate();
            bytes memory oidBytes = PixelDerV1.slice(cert, extension.start, oid.end);
            uint256 inner = oid.end;
            bool critical;
            PixelDerV1.Tlv memory value = PixelDerV1.child(cert, extension, inner);
            if (value.tag == 0x01) {
                if (value.end != value.start + 1 || cert[value.start] != 0xff)
                    revert InvalidCertificate();
                critical = true;
                inner = value.end;
                value = PixelDerV1.child(cert, extension, inner);
            }
            if (value.tag != 0x04 || value.end != extension.end)
                revert InvalidCertificate();
            bytes32 id = keccak256(oidBytes);
            if (id == keccak256(ATTEST_OID)) {
                if (leaf.attestation.length != 0 || critical) revert InvalidCertificate();
                leaf.attestation = PixelDerV1.slice(cert, value.start, value.end);
            } else if (id == keccak256(KEY_USAGE_OID)) {
                if (usageFound || !critical) revert InvalidCertificate();
                usageFound = true;
                bytes memory usage = PixelDerV1.slice(cert, value.start, value.end);
                PixelDerV1.Tlv memory bits = PixelDerV1.exact(usage, 0x03);
                if (bits.end < bits.start + 2 || uint8(usage[bits.start]) > 7)
                    revert InvalidCertificate();
                leaf.digitalSignature = (uint8(usage[bits.start + 1]) & 0x80) != 0;
                uint8 unused = uint8(usage[bits.start]);
                if (unused != 0
                    && (uint8(usage[bits.end - 1]) & ((uint8(1) << unused) - 1)) != 0)
                    revert InvalidCertificate();
            } else if (id == keccak256(BASIC_CONSTRAINTS_OID)) {
                if (basicFound) revert InvalidCertificate();
                basicFound = true;
                bytes memory basic = PixelDerV1.slice(cert, value.start, value.end);
                PixelDerV1.Tlv memory seq = PixelDerV1.exact(basic, 0x30);
                if (seq.start < seq.end) {
                    PixelDerV1.Tlv memory ca = PixelDerV1.child(basic, seq, seq.start);
                    if (ca.tag != 0x01 || ca.end != seq.end
                        || ca.end != ca.start + 1 || basic[ca.start] != 0)
                        revert InvalidCertificate();
                }
            } else if (critical) {
                revert InvalidCertificate();
            }
            cur = extension.end;
        }
        if (cur != list.end || !usageFound) revert InvalidCertificate();
    }

}
