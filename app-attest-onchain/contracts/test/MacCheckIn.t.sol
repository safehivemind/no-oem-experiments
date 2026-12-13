// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {Test} from "forge-std/Test.sol";
import {MacCheckIn, IAttestVerifier, ICDRegistry} from "../src/MacCheckIn.sol";

/// Stands in for AppleAttestAnyBuildV1 + CDRegistry: proof = (signed context, cdhash, counter), and like the
/// real verifier each key (here: each cdhash) accepts only increasing counters.
contract MockAttest is IAttestVerifier, ICDRegistry {
    mapping(bytes32 => bytes32) public buildOf;
    mapping(bytes32 => bool) public approved;
    mapping(bytes32 => uint32) counter;
    function admit(bytes32 cdhash, bytes32 b) external { buildOf[cdhash] = b; approved[b] = true; }
    function revoke(bytes32 b) external { approved[b] = false; }
    function cds() external view returns (ICDRegistry) { return this; }
    function verify(bytes32 context, bytes calldata proof) external returns (bytes32 kid) {
        (bytes32 signed, bytes32 cdhash, uint32 n) = abi.decode(proof, (bytes32, bytes32, uint32));
        require(signed == context, "assertion signature");
        require(buildOf[cdhash] != 0, "build not admitted");
        require(n > counter[cdhash], "assertion replay");
        counter[cdhash] = n;
        kid = cdhash;
    }
    function assertionEvidence(bytes32 kid) external pure returns (bytes32, bytes32, bytes32, uint64, uint32) {
        return (0, kid, 0, 0, 0);
    }
}

contract MacCheckInTest is Test {
    MacCheckIn g;
    MockAttest m;
    address alice = address(0xA11CE);
    address mallory = address(0xBAD);
    bytes32 constant APP = keccak256("app cdhash");
    bytes32 constant RESIGNED = keccak256("app re-signed by another team");
    bytes32 constant OTHER = keccak256("another program");
    bytes32 constant BUILD = keccak256("approved build");
    bytes32 constant CHIP = "Apple M4 Pro";
    uint32 constant CHIP_ID = 0x6040;
    bytes32 constant MAC = keccak256("device tag of one Mac");
    uint32 n;
    event CheckIn(string handle, bytes32 indexed device, bytes32 chip, uint32 chipId, bytes32 cdhash);

    function setUp() public {
        m = new MockAttest();
        m.admit(APP, BUILD);
        m.admit(RESIGNED, BUILD);
        m.admit(OTHER, keccak256("other build"));
        g = new MacCheckIn(m, BUILD);
    }

    function checkinProof(string memory handle, bytes32 cdhash) internal returns (bytes memory) {
        return abi.encode(g.checkinContext(handle, CHIP, CHIP_ID, MAC), cdhash, ++n);
    }

    function claimProof(address to, bytes32 cdhash) internal returns (bytes memory) {
        return abi.encode(g.claimContext(to, CHIP, CHIP_ID, MAC), cdhash, ++n);
    }

    function test_anyoneSubmitsCheckIn() public {
        bytes memory pf = checkinProof("octocat", RESIGNED);
        vm.expectEmit(address(g));
        emit CheckIn("octocat", MAC, CHIP, CHIP_ID, RESIGNED);
        vm.prank(mallory);
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, pf);
    }

    function test_checkInRepeatsWithFreshAssertions() public {
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, checkinProof("octocat", APP));
        vm.roll(block.number + 5);
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, checkinProof("octocat", APP));
        assertEq(g.checkInCount(), 2);
        assertEq(g.checkInBlocks(1), g.checkInBlocks(0) + 5);
    }

    function test_checkInReplayRefused() public {
        bytes memory pf = checkinProof("octocat", APP);
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, pf);
        vm.expectRevert("assertion replay");
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, pf);
    }

    function test_wrongHandleRefused() public {
        bytes memory pf = checkinProof("octocat", APP);
        vm.expectRevert("assertion signature");
        g.checkIn("mallory", CHIP, CHIP_ID, MAC, pf);
    }

    function test_wrongChipRefused() public {
        bytes memory pf = checkinProof("octocat", APP);
        vm.expectRevert("assertion signature");
        g.checkIn("octocat", "Apple M9 Ultra", CHIP_ID, MAC, pf);
    }

    function test_checkInWrongBuildRefused() public {
        bytes memory pf = checkinProof("octocat", OTHER);
        vm.expectRevert("build");
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, pf);
    }

    function test_revokedBuildRefused() public {
        m.revoke(BUILD);
        bytes memory pf = checkinProof("octocat", APP);
        vm.expectRevert("build");
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, pf);
        pf = claimProof(alice, APP);
        vm.expectRevert("build");
        g.claim(alice, CHIP, CHIP_ID, MAC, pf);
    }

    function test_handleCharset() public {
        bytes memory pf = checkinProof("<b>x</b>", APP);
        vm.expectRevert("handle");
        g.checkIn("<b>x</b>", CHIP, CHIP_ID, MAC, pf);
        pf = checkinProof("", APP);
        vm.expectRevert("handle");
        g.checkIn("", CHIP, CHIP_ID, MAC, pf);
        string memory long = "a123456789a123456789a123456789a12345678x";
        pf = checkinProof(long, APP);
        vm.expectRevert("handle");
        g.checkIn(long, CHIP, CHIP_ID, MAC, pf);
    }

    /// The two messages are domain-separated: a check-in assertion cannot claim and vice versa.
    function test_messagesDomainSeparated() public {
        bytes memory pf = claimProof(alice, APP);
        vm.expectRevert("assertion signature");
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, pf);
        pf = checkinProof("octocat", APP);
        vm.expectRevert("assertion signature");
        g.claim(alice, CHIP, CHIP_ID, MAC, pf);
    }

    function test_checkInDoesNotConsumeClaim() public {
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, checkinProof("octocat", APP));
        uint256 id = g.claim(alice, CHIP, CHIP_ID, MAC, claimProof(alice, APP));
        assertEq(g.ownerOf(id), alice);
        g.checkIn("octocat", CHIP, CHIP_ID, MAC, checkinProof("octocat", APP));
    }

    function test_anyoneSubmitsClaimMintsToSignedRecipient() public {
        bytes memory pf = claimProof(alice, RESIGNED);
        vm.prank(mallory);
        uint256 id = g.claim(alice, CHIP, CHIP_ID, MAC, pf);
        assertEq(id, uint256(MAC));
        assertEq(g.ownerOf(id), alice);
        assertEq(g.balanceOf(alice), 1);
        (bytes32 chip, uint32 chipId,, bytes32 cdhash) = g.info(id);
        assertEq(chip, CHIP);
        assertEq(chipId, CHIP_ID);
        assertEq(cdhash, RESIGNED);
    }

    function test_claimRedirectRefused() public {
        bytes memory pf = claimProof(alice, APP);
        vm.expectRevert("assertion signature");
        g.claim(mallory, CHIP, CHIP_ID, MAC, pf);
    }

    /// A second App Attest key on the same Mac (here: another signed copy) cannot claim again.
    function test_oneTokenPerChip() public {
        g.claim(alice, CHIP, CHIP_ID, MAC, claimProof(alice, APP));
        bytes memory pf = claimProof(mallory, RESIGNED);
        vm.expectRevert("claimed");
        g.claim(mallory, CHIP, CHIP_ID, MAC, pf);
    }

    function test_claimWrongBuildRefused() public {
        bytes memory pf = claimProof(alice, OTHER);
        vm.expectRevert("build");
        g.claim(alice, CHIP, CHIP_ID, MAC, pf);
    }

    function test_contextsBindEverything() public view {
        assertEq(g.checkinContext("octocat", CHIP, CHIP_ID, MAC),
            sha256(abi.encodePacked("app-attest-onchain/checkin/1", block.chainid, address(g), "octocat", CHIP, CHIP_ID, MAC)));
        assertEq(g.claimContext(alice, CHIP, CHIP_ID, MAC),
            sha256(abi.encodePacked("app-attest-onchain/claim/1", block.chainid, address(g), alice, CHIP, CHIP_ID, MAC)));
    }

    function test_tokenURIRendersChip() public {
        uint256 id = g.claim(alice, CHIP, CHIP_ID, MAC, claimProof(alice, APP));
        assertGt(bytes(g.tokenURI(id)).length, 1000);
    }
}
