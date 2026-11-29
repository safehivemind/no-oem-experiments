// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MockELEVerifier {
    bytes public storedPubkey;

    function setPubkey(bytes calldata pk) external {
        storedPubkey = pk;
    }

    function verifyCertChain(bytes calldata, bytes32) external view returns (bytes memory) {
        return storedPubkey;
    }
}

contract MockBLSVerifier {
    bool public shouldVerify = true;

    function setShouldVerify(bool v) external {
        shouldVerify = v;
    }

    function verify(bytes calldata, uint64, bytes calldata) external view returns (bool) {
        return shouldVerify;
    }
}
