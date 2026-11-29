// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelDerV1} from "./PixelDerV1.sol";

/// @notice Parses signed Android KeyDescription bytes from an X.509 leaf.
/// The caller must first authenticate the leaf chain. All required fields are
/// taken from DER, not from relayer-provided hints.
library PixelAndroidAttestV1 {
    error InvalidAttestation();

    struct Facts {
        bytes challenge;
        bytes packageName;
        bytes32 signingCertDigest;
        bytes32 verifiedBootHash;
        bool deviceLocked;
        uint8 verifiedBootState;
    }

    function parse(bytes memory extension) internal pure returns (Facts memory facts) {
        PixelDerV1.Tlv memory keyDesc = PixelDerV1.exact(extension, 0x30);
        uint256 cur = keyDesc.start;
        PixelDerV1.Tlv memory field;
        (field, cur) = _next(extension, keyDesc, cur, 0x02); // attestationVersion
        if (_positive(extension, field) < 300) revert InvalidAttestation();
        (field, cur) = _next(extension, keyDesc, cur, 0x0a); // attestationSecurityLevel
        if (_positive(extension, field) != 2) revert InvalidAttestation();
        (field, cur) = _next(extension, keyDesc, cur, 0x02); // keyMintVersion
        if (_positive(extension, field) < 300) revert InvalidAttestation();
        (field, cur) = _next(extension, keyDesc, cur, 0x0a); // keyMintSecurityLevel
        if (_positive(extension, field) != 2) revert InvalidAttestation();
        (field, cur) = _next(extension, keyDesc, cur, 0x04); // challenge
        if (field.end == field.start || field.end - field.start > 128)
            revert InvalidAttestation();
        facts.challenge = PixelDerV1.slice(extension, field.start, field.end);
        (, cur) = _next(extension, keyDesc, cur, 0x04); // uniqueId
        (field, cur) = _next(extension, keyDesc, cur, 0x30); // softwareEnforced
        _software(extension, field, facts);
        (field, cur) = _next(extension, keyDesc, cur, 0x30); // hardwareEnforced
        _hardware(extension, field, facts);
        if (cur != keyDesc.end || facts.packageName.length == 0
            || facts.verifiedBootHash == bytes32(0)) revert InvalidAttestation();
    }

    function _software(bytes memory data, PixelDerV1.Tlv memory list,
                       Facts memory facts) private pure {
        uint256 cur = list.start;
        bool found;
        while (cur < list.end) {
            PixelDerV1.Tlv memory item = PixelDerV1.child(data, list, cur);
            if (item.tag == 0xbf8545) { // [709] attestationApplicationId
                if (found) revert InvalidAttestation();
                found = true;
                PixelDerV1.Tlv memory octet = PixelDerV1.child(data, item, item.start);
                if (octet.tag != 0x04 || octet.end != item.end)
                    revert InvalidAttestation();
                _appId(PixelDerV1.slice(data, octet.start, octet.end), facts);
            }
            cur = item.end;
        }
        if (!found || cur != list.end) revert InvalidAttestation();
    }

    function _hardware(bytes memory data, PixelDerV1.Tlv memory list,
                       Facts memory facts) private pure {
        uint256 cur = list.start;
        bool found;
        uint256 seen;
        while (cur < list.end) {
            PixelDerV1.Tlv memory item = PixelDerV1.child(data, list, cur);
            if (item.tag == 0xa1) { // [1] purpose
                if ((seen & 1) != 0 || !_setContains(data, item, 2))
                    revert InvalidAttestation();
                seen |= 1;
            } else if (item.tag == 0xa2) { // [2] algorithm EC
                if ((seen & 2) != 0 || _integerField(data, item) != 3)
                    revert InvalidAttestation();
                seen |= 2;
            } else if (item.tag == 0xa3) { // [3] keySize 256
                if ((seen & 4) != 0 || _integerField(data, item) != 256)
                    revert InvalidAttestation();
                seen |= 4;
            } else if (item.tag == 0xa5) { // [5] SHA-256 digest
                if ((seen & 8) != 0 || !_setContains(data, item, 4))
                    revert InvalidAttestation();
                seen |= 8;
            } else if (item.tag == 0xaa) { // [10] EC curve P-256
                if ((seen & 16) != 0 || _integerField(data, item) != 1)
                    revert InvalidAttestation();
                seen |= 16;
            } else if (item.tag == 0xbf853e) { // [702] generated origin
                if ((seen & 32) != 0 || _integerField(data, item) != 0)
                    revert InvalidAttestation();
                seen |= 32;
            } else if (item.tag == 0xbf8377) { // [503] noAuthRequired
                if ((seen & 64) != 0) revert InvalidAttestation();
                PixelDerV1.Tlv memory marker = PixelDerV1.child(data, item, item.start);
                if (marker.tag != 0x05 || marker.end != item.end
                    || marker.start != marker.end) revert InvalidAttestation();
                seen |= 64;
            } else if (item.tag == 0xbf8540) { // [704] rootOfTrust
                if (found) revert InvalidAttestation();
                found = true;
                PixelDerV1.Tlv memory root = PixelDerV1.child(data, item, item.start);
                if (root.tag != 0x30 || root.end != item.end)
                    revert InvalidAttestation();
                _root(data, root, facts);
            } else if (item.tag == 0xbf8545) {
                revert InvalidAttestation(); // app identity must have one source
            }
            cur = item.end;
        }
        if (!found || cur != list.end || seen != 127) revert InvalidAttestation();
    }

    function _integerField(bytes memory data, PixelDerV1.Tlv memory wrapper)
        private pure returns (uint256)
    {
        PixelDerV1.Tlv memory value = PixelDerV1.child(data, wrapper, wrapper.start);
        if (value.tag != 0x02 || value.end != wrapper.end)
            revert InvalidAttestation();
        return _positive(data, value);
    }

    function _setContains(bytes memory data, PixelDerV1.Tlv memory wrapper,
                          uint256 expected) private pure returns (bool found) {
        PixelDerV1.Tlv memory set = PixelDerV1.child(data, wrapper, wrapper.start);
        if (set.tag != 0x31 || set.end != wrapper.end) revert InvalidAttestation();
        uint256 cur = set.start;
        while (cur < set.end) {
            PixelDerV1.Tlv memory value = PixelDerV1.child(data, set, cur);
            if (value.tag != 0x02) revert InvalidAttestation();
            if (_positive(data, value) == expected) {
                if (found) revert InvalidAttestation();
                found = true;
            }
            cur = value.end;
        }
        if (cur != set.end) revert InvalidAttestation();
    }

    function _root(bytes memory data, PixelDerV1.Tlv memory root,
                   Facts memory facts) private pure {
        uint256 cur = root.start;
        PixelDerV1.Tlv memory field;
        (field, cur) = _next(data, root, cur, 0x04); // verifiedBootKey
        if (field.end == field.start) revert InvalidAttestation();
        (field, cur) = _next(data, root, cur, 0x01); // deviceLocked
        if (field.end != field.start + 1
            || (data[field.start] != 0xff && data[field.start] != 0x00))
            revert InvalidAttestation();
        facts.deviceLocked = data[field.start] == 0xff;
        (field, cur) = _next(data, root, cur, 0x0a); // verifiedBootState
        uint256 state = _positive(data, field);
        if (state > 3) revert InvalidAttestation();
        facts.verifiedBootState = uint8(state);
        (field, cur) = _next(data, root, cur, 0x04); // verifiedBootHash
        if (field.end != field.start + 32 || cur != root.end)
            revert InvalidAttestation();
        bytes32 hash;
        assembly { hash := mload(add(add(data, 0x20), mload(add(field, 0x20)))) }
        facts.verifiedBootHash = hash;
    }

    function _appId(bytes memory encoded, Facts memory facts) private pure {
        PixelDerV1.Tlv memory app = PixelDerV1.exact(encoded, 0x30);
        uint256 cur = app.start;
        PixelDerV1.Tlv memory packages;
        (packages, cur) = _next(encoded, app, cur, 0x31);
        PixelDerV1.Tlv memory digests;
        (digests, cur) = _next(encoded, app, cur, 0x31);
        if (cur != app.end) revert InvalidAttestation();
        PixelDerV1.Tlv memory package = PixelDerV1.child(encoded, packages, packages.start);
        if (package.tag != 0x30 || package.end != packages.end)
            revert InvalidAttestation();
        cur = package.start;
        PixelDerV1.Tlv memory name;
        (name, cur) = _next(encoded, package, cur, 0x04);
        facts.packageName = PixelDerV1.slice(encoded, name.start, name.end);
        PixelDerV1.Tlv memory version;
        (version, cur) = _next(encoded, package, cur, 0x02);
        _positive(encoded, version);
        if (cur != package.end) revert InvalidAttestation();
        PixelDerV1.Tlv memory digest = PixelDerV1.child(encoded, digests, digests.start);
        if (digest.tag != 0x04 || digest.end != digests.end
            || digest.end != digest.start + 32) revert InvalidAttestation();
        bytes32 hash;
        assembly { hash := mload(add(add(encoded, 0x20), mload(add(digest, 0x20)))) }
        facts.signingCertDigest = hash;
    }

    function _next(bytes memory data, PixelDerV1.Tlv memory parent,
                   uint256 offset, uint32 expectedTag)
        private pure returns (PixelDerV1.Tlv memory field, uint256 next)
    {
        field = PixelDerV1.child(data, parent, offset);
        if (field.tag != expectedTag) revert InvalidAttestation();
        return (field, field.end);
    }

    function _positive(bytes memory data, PixelDerV1.Tlv memory field)
        private pure returns (uint256 value)
    {
        uint256 length = field.end - field.start;
        if (length == 0 || length > 8 || (uint8(data[field.start]) & 0x80) != 0
            || (length > 1 && data[field.start] == 0
                && (uint8(data[field.start + 1]) & 0x80) == 0))
            revert InvalidAttestation();
        for (uint256 i = field.start; i < field.end; i++)
            value = (value << 8) | uint8(data[i]);
    }
}
