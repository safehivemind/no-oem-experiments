// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {Test} from "forge-std/Test.sol";
import {CDRegistry} from "../src/CDRegistry.sol";

/// v1 attest-nft copies from the Mac mini (tools/cd_args.py): dev = Apple Development, devid = Developer ID
/// build, notarized = the released notarized copy. A re-signer's copy is made from dev by swapping the
/// identity strings in the entitlements (same lengths, so the DER shape holds) and rewriting slots -7, -1, -3.
contract CDRegistryTest is Test {
    struct Copy { bytes cd; bytes page0; bytes ent; CDRegistry.Seal s; }
    CDRegistry r;
    Copy dev;

    function load(string memory name) internal view returns (Copy memory c) {
        string memory j = vm.readFile(string.concat("test/fixtures/", name, ".json"));
        c.cd = vm.parseJsonBytes(j, ".cd");
        c.page0 = vm.parseJsonBytes(j, ".page0");
        c.ent = vm.parseJsonBytes(j, ".ent");
        c.s = CDRegistry.Seal(vm.parseJsonBytes(j, ".infoPrefix"), vm.parseJsonString(j, ".bundleId"), vm.parseJsonBytes(j, ".infoSuffix"),
            vm.parseJsonBytes(j, ".resPrefix"), vm.parseJsonBytes32(j, ".profileHash"), vm.parseJsonBytes(j, ".resSuffix"));
    }

    function setUp() public {
        r = new CDRegistry();
        dev = load("v1-dev");
        r.setBuild(dev.cd, dev.page0, dev.ent, dev.s);
    }

    function register(Copy memory c) internal returns (bytes32) {
        return r.registerBuild(c.cd, c.page0, c.ent, c.s);
    }

    function setSlot(bytes memory cd, uint256 k, bytes32 h) internal pure {
        uint256 off = uint32(bytes4(abi.encodePacked(cd[0x10], cd[0x11], cd[0x12], cd[0x13]))) - 32 * k;
        assembly { mstore(add(add(cd, 0x20), off), h) }
    }

    function replace(bytes memory b, bytes memory from, bytes memory to) internal pure returns (bytes memory) {
        require(from.length == to.length);
        uint256 n;
        for (uint256 i = 0; i + from.length <= b.length; i++) {
            if (keccak256(slice(b, i, from.length)) != keccak256(from)) continue;
            for (uint256 j = 0; j < to.length; j++) b[i + j] = to[j];
            n++;
        }
        require(n > 0, "not found");
        return b;
    }

    /// b with ins placed before the first occurrence of marker.
    function insert(bytes memory b, bytes memory marker, bytes memory ins) internal pure returns (bytes memory) {
        for (uint256 i = 0; i + marker.length <= b.length; i++) {
            if (keccak256(slice(b, i, marker.length)) == keccak256(marker)) return abi.encodePacked(slice(b, 0, i), ins, slice(b, i, b.length - i));
        }
        revert("not found");
    }

    function slice(bytes memory b, uint256 i, uint256 n) internal pure returns (bytes memory o) {
        o = new bytes(n);
        for (uint256 j = 0; j < n; j++) o[j] = b[i + j];
    }

    /// Rewrites the Info.plist and CodeResources slots from the copy's seal, as codesign would.
    function reseal(Copy memory c) internal view {
        setSlot(c.cd, 1, sha256(abi.encodePacked(c.s.infoPrefix, c.s.bundleId, c.s.infoSuffix)));
        setSlot(c.cd, 3, sha256(abi.encodePacked(c.s.resPrefix, r.base64(c.s.profileHash), c.s.resSuffix)));
    }

    /// Another team's copy: team ABCDE12345, bundle org.example.guestbk, its own profile.
    function otherTeam() internal view returns (Copy memory c) {
        c = load("v1-dev");
        c.ent = replace(replace(c.ent, "DC9JH5DRMY", "ABCDE12345"), "dev.dsmack.provider", "org.example.guestbk");
        setSlot(c.cd, 7, sha256(abi.encodePacked(uint32(0xfade7172), uint32(c.ent.length + 8), c.ent)));
        c.s.bundleId = "org.example.guestbk";
        c.s.profileHash = keccak256("another team's provisioning profile");
        reseal(c);
    }

    function test_base64MatchesCodeResources() public view {
        assertEq(r.base64(dev.s.profileHash), bytes("b2VFywA6dvTt9vJ2MSiwtnAyub+Ql5UDktihBDuCEXw="));
        assertEq(r.base64(bytes32(0)), bytes("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    }

    function test_approvedCopyRegisters() public {
        assertEq(register(dev), 0xb24b66b469072ab69ded9094e26c032c71535b0eae8c726bf31ea11d271d00b8);
    }

    function test_onlyOwnerRevokes() public {
        bytes32 id = r.buildId();
        vm.prank(address(0xBEEF));
        vm.expectRevert("owner");
        r.revokeBuild(id);
    }

    function test_revokedBuildRefusesCopiesAndResolvesNothing() public {
        bytes32 h = register(dev);
        bytes32 id = r.buildId();
        assertEq(r.rpIdHash(h), r.rpOf(h));
        r.revokeBuild(id);
        assertFalse(r.approved(id));
        assertEq(r.rpIdHash(h), 0);
        vm.expectRevert("not an approved build");
        register(dev);
        vm.expectRevert("not approved");
        r.revokeBuild(id);
    }

    function test_otherBundleIdAndProfileAdmitted() public {
        bytes32 h = register(otherTeam());
        assertEq(r.buildOf(h), r.buildId());
        assertEq(r.rpOf(h), sha256("ABCDE12345.org.example.guestbk"));
        assertEq(r.teamIdHash(h), sha256("ABCDE12345"));
        assertEq(r.bundleIdHash(h), sha256("org.example.guestbk"));
    }

    /// The real Developer ID copy adds CFBundleShortVersionString to Info.plist.
    function test_realDeveloperIdCopyRefusedForInfoPlistKey() public {
        Copy memory c = load("v1-devid");
        vm.expectRevert("not an approved build");
        register(c);
    }

    /// Approving the Developer ID template admits the built and the notarized copies: their
    /// requirements (slot -2) and XML entitlements (slot -5) differ, and both are free.
    function test_notarizedCopyAdmittedUnderDeveloperIdTemplate() public {
        CDRegistry r2 = new CDRegistry();
        Copy memory a = load("v1-devid");
        Copy memory b = load("v1-notarized");
        r2.setBuild(a.cd, a.page0, a.ent, a.s);
        bytes32 h = r2.registerBuild(b.cd, b.page0, b.ent, b.s);
        assertEq(h, 0x6b5053c08de171db34d51eeab0c55a0d69936f5b8e7ec0866f993f1942391ae1);
        assertEq(r2.buildOf(h), r2.buildId());
    }

    function test_addedInfoPlistKeyRefused() public {
        Copy memory c = otherTeam();
        c.s.infoSuffix = insert(c.s.infoSuffix, "</dict></plist>", "<key>LSEnvironment</key><dict><key>X</key><string>1</string></dict>\n");
        reseal(c);
        vm.expectRevert("not an approved build");
        register(c);
    }

    function test_changedInfoPlistValueRefused() public {
        Copy memory c = otherTeam();
        c.s.infoSuffix = replace(c.s.infoSuffix, "<string>27.0</string>", "<string>26.0</string>");
        reseal(c);
        vm.expectRevert("not an approved build");
        register(c);
    }

    function test_extraSealedFileRefused() public {
        Copy memory c = otherTeam();
        c.s.resPrefix = insert(c.s.resPrefix, "\t\t<key>embedded.provisionprofile</key>", "\t\t<key>Resources/x.dylib</key>\n\t\t<dict>\n\t\t\t<key>hash2</key>\n\t\t\t<data>\n\t\t\tAAAA\n\t\t\t</data>\n\t\t</dict>\n");
        reseal(c);
        vm.expectRevert("not an approved build");
        register(c);
    }

    function test_changedRulesRefused() public {
        Copy memory c = otherTeam();
        c.s.resSuffix = replace(c.s.resSuffix, "<real>1000</real>", "<real>9000</real>");
        reseal(c);
        vm.expectRevert("not an approved build");
        register(c);
    }

    function test_sealMustMatchSlots() public {
        Copy memory c = otherTeam();
        c.s.profileHash = keccak256("not the profile codesign hashed");
        vm.expectRevert("resources slot");
        register(c);
        c = otherTeam();
        c.s.infoSuffix = replace(c.s.infoSuffix, "AttestNFT", "AttestNFX");
        vm.expectRevert("Info.plist slot");
        register(c);
    }

    function test_bundleIdMustMatchEntitlementAndCharset() public {
        Copy memory c = otherTeam();
        c.s.bundleId = "dev.dsmack.provider";
        reseal(c);
        vm.expectRevert("bundle id");
        register(c);
        c = otherTeam();
        c.s.bundleId = "org.example.guestbk</string><key>LSEnvironment</key><string>x";
        reseal(c);
        vm.expectRevert("bundle id");
        register(c);
    }

    /// v2 app (guestbook names): the approved Apple Development build admits its notarized Developer ID copy.
    function test_v2NotarizedCopyAdmittedUnderApprovedDevBuild() public {
        CDRegistry r2 = new CDRegistry();
        Copy memory a = load("v2-dev");
        Copy memory b = load("v2-notarized");
        r2.setBuild(a.cd, a.page0, a.ent, a.s);
        assertEq(r2.registerBuild(a.cd, a.page0, a.ent, a.s), 0xf4a7849f916dbeed776e7f5e86670c73cc4fa3e0de1c2573f69cb8e71e019803);
        bytes32 h = r2.registerBuild(b.cd, b.page0, b.ent, b.s);
        assertEq(h, 0x4c83de8f282862662f073f1a31b1bfe34f139d1b207910b0052814190dd95626);
        assertEq(r2.buildOf(h), r2.buildId());
    }

    /// v3 check-in app (app-attest-onchain names): the same rule for the build now deployed.
    function test_v3NotarizedCopyAdmittedUnderApprovedDevBuild() public {
        CDRegistry r2 = new CDRegistry();
        Copy memory a = load("v3-dev");
        Copy memory b = load("v3-notarized");
        r2.setBuild(a.cd, a.page0, a.ent, a.s);
        assertEq(r2.registerBuild(a.cd, a.page0, a.ent, a.s), 0xe09ed53cc651c2312ab2ead21e28d0a6edc5d7ab4c33d50256848637480451aa);
        bytes32 h = r2.registerBuild(b.cd, b.page0, b.ent, b.s);
        assertEq(h, 0x5ba134fddadc093807f60994ff15544b8402c27e3abe9f7700fde07f14bd2272);
        assertEq(r2.buildOf(h), r2.buildId());
    }
}
