// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {PixelDerV1} from "./PixelDerV1.sol";

/// @notice Canonical X.509 UTCTime/GeneralizedTime validity for RKP chains.
library PixelX509TimeV1 {
    error InvalidTime();

    function validAt(bytes memory validityDer, uint256 timestamp)
        internal pure returns (bool)
    {
        (uint256 start, uint256 end) = bounds(validityDer);
        return timestamp >= start && timestamp <= end;
    }

    function bounds(bytes memory validityDer)
        internal pure returns (uint256 notBefore, uint256 notAfter)
    {
        PixelDerV1.Tlv memory validity = PixelDerV1.exact(validityDer, 0x30);
        PixelDerV1.Tlv memory start = PixelDerV1.child(validityDer, validity, validity.start);
        PixelDerV1.Tlv memory end = PixelDerV1.child(validityDer, validity, start.end);
        if (end.end != validity.end) revert InvalidTime();
        notBefore = _seconds(validityDer, start);
        notAfter = _seconds(validityDer, end);
        if (notBefore > notAfter) revert InvalidTime();
    }

    function _seconds(bytes memory data, PixelDerV1.Tlv memory field)
        private pure returns (uint256)
    {
        uint256 length = field.end - field.start;
        uint256 year;
        uint256 at = field.start;
        if (field.tag == 0x17 && length == 13) {
            year = _number(data, at, 2);
            year += year >= 50 ? 1900 : 2000;
            at += 2;
        } else if (field.tag == 0x18 && length == 15) {
            year = _number(data, at, 4);
            at += 4;
        } else {
            revert InvalidTime();
        }
        uint256 month = _number(data, at, 2); at += 2;
        uint256 day = _number(data, at, 2); at += 2;
        uint256 hour = _number(data, at, 2); at += 2;
        uint256 minute = _number(data, at, 2); at += 2;
        uint256 second = _number(data, at, 2); at += 2;
        if (data[at] != 0x5a || year < 1970 || year > 9999
            || month < 1 || month > 12 || hour > 23
            || minute > 59 || second > 59) revert InvalidTime();
        uint256[12] memory daysPerMonth =
            [uint256(31), 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        uint256 maxDay = daysPerMonth[month - 1];
        if (month == 2 && _leap(year)) maxDay = 29;
        if (day < 1 || day > maxDay) revert InvalidTime();
        uint256 adjustedYear = year - (month <= 2 ? 1 : 0);
        uint256 era = adjustedYear / 400;
        uint256 yearOfEra = adjustedYear - era * 400;
        uint256 adjustedMonth = month > 2 ? month - 3 : month + 9;
        uint256 dayOfYear = (153 * adjustedMonth + 2) / 5 + day - 1;
        uint256 yearDay = yearOfEra * 365 + yearOfEra / 4
            - yearOfEra / 100 + dayOfYear;
        uint256 daysFromCivil = era * 146097 + yearDay;
        if (daysFromCivil < 719468) revert InvalidTime();
        return (daysFromCivil - 719468) * 86400
            + hour * 3600 + minute * 60 + second;
    }

    function _number(bytes memory data, uint256 at, uint256 count)
        private pure returns (uint256 value)
    {
        for (uint256 i; i < count; i++) {
            uint8 digit = uint8(data[at + i]);
            if (digit < 0x30 || digit > 0x39) revert InvalidTime();
            value = value * 10 + digit - 0x30;
        }
    }

    function _leap(uint256 year) private pure returns (bool) {
        return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    }
}
