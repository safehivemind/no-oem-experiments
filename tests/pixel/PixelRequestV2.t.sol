// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {DemoV1} from "../../contracts/application/DemoV1.sol";
import {PixelRequestV2} from "../../contracts/pixel/PixelRequestV2.sol";

contract PixelRequestHarness {
    function check(address application, bytes32 policy, bytes32 context,
                   bytes memory requestAbi, bytes memory peerPoint) external view {
        PixelRequestV2.check(application, policy, context, requestAbi, peerPoint);
    }
}

contract PixelRequestV2Test is Test {
    PixelRequestHarness harness = new PixelRequestHarness();
    address constant APPLICATION = address(0x1234);
    bytes32 constant FAMILY =
        0x4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b;
    bytes32 constant POLICY =
        0x4a1d9c5c6d359813dd948648a6c6f5d3cc890e12abed3fb23de1a769078af94d;

    function _peer() private pure returns (bytes memory point) {
        point = new bytes(65);
        point[0] = 0x04;
        point[64] = 0x01;
    }

    function _request(bytes memory peer) private pure returns (DemoV1.Request memory r) {
        r.action = DemoV1.Action.Join;
        r.category = keccak256(abi.encode(uint256(1), FAMILY, POLICY));
        r.owner = address(0x11);
        r.memberSigner = address(0x22);
        r.sessionKeyHash = keccak256(peer);
        r.nonce = 7;
        r.validUntil = 123;
        r.epoch = 1;
    }

    function _context(DemoV1.Request memory r) private view returns (bytes32) {
        return keccak256(abi.encode("NO_OEM_APPLICATION_V1", block.chainid,
            APPLICATION, r));
    }

    function testCompleteRequestAndPeerPointBindContext() public {
        bytes memory peer = _peer();
        DemoV1.Request memory r = _request(peer);
        bytes32 context = _context(r);
        harness.check(APPLICATION, POLICY, context, abi.encode(r), peer);

        bytes memory changedPeer = _peer();
        changedPeer[64] = 0x02;
        vm.expectRevert(PixelRequestV2.InvalidRequestBinding.selector);
        harness.check(APPLICATION, POLICY, context, abi.encode(r), changedPeer);

        r.nonce++;
        vm.expectRevert(PixelRequestV2.InvalidRequestBinding.selector);
        harness.check(APPLICATION, POLICY, context, abi.encode(r), peer);

        r = _request(peer);
        r.sessionKeyHash = bytes32(uint256(3));
        vm.expectRevert(PixelRequestV2.InvalidRequestBinding.selector);
        harness.check(APPLICATION, POLICY, _context(r), abi.encode(r), peer);

        r = _request(peer);
        r.category = bytes32(uint256(9));
        vm.expectRevert(PixelRequestV2.InvalidRequestBinding.selector);
        harness.check(APPLICATION, POLICY, _context(r), abi.encode(r), peer);
    }

}
