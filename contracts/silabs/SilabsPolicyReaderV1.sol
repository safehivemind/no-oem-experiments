// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {DemoV1} from "../application/DemoV1.sol";

/// Never deployed. The chip sends this creation code as a `to`-less eth_call
/// to its pinned TLS RPC at a named block; the constructor's return data is a
/// fixed 47-word view of DemoV1 at that block. Layout (32-byte words):
///   0 chain id, 1 number, 2 timestamp, 3 application codehash, 4 paused,
///   5-16 local member, 17-28 peer member, 29-37 keys(scope), 38-46 keys(0).
/// Member: owner, category, lastChecked, revoked, isActive, sessionKeyHash,
///   then its category: adapter, adapterCodeHash, family, policy, overall, enabled.
/// Keys: custody x, y, bootstrapMember, committed, application x, y,
///   bootstrapMember, epoch, committed.
contract SilabsPolicyReaderV1 {
    constructor(DemoV1 app, bytes32 local, bytes32 peer, bytes32 scope) {
        bytes memory out = bytes.concat(
            abi.encode(block.chainid, block.number, block.timestamp, address(app).codehash, app.paused()),
            _member(app, local), _member(app, peer), _keys(app, scope), _keys(app, 0));
        assembly { return(add(out, 32), mload(out)) }
    }

    function _member(DemoV1 app, bytes32 id) private view returns (bytes memory) {
        (address owner, bytes32 category, uint64 lastChecked, bool revoked) = app.members(id);
        (address adapter, bytes32 codeHash, bytes32 family, bytes32 policy, bool overall, bool enabled)
            = app.categories(category);
        return bytes.concat(
            abi.encode(owner, category, lastChecked, revoked, app.isActive(id), app.memberSessionKeyHash(id)),
            abi.encode(adapter, codeHash, family, policy, overall, enabled));
    }

    function _keys(DemoV1 app, bytes32 scope) private view returns (bytes memory) {
        (uint256 x, uint256 y, bytes32 member, bool committed) = app.sharedKeys(scope);
        (uint256 ax, uint256 ay, bytes32 amember, uint64 epoch, bool acommitted) = app.applicationKeys(scope);
        return bytes.concat(abi.encode(x, y, member, committed), abi.encode(ax, ay, amember, epoch, acommitted));
    }
}
