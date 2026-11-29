// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {Test} from "forge-std/Test.sol";
import {ECDSA} from "../../contracts/application/vendor/openzeppelin-contracts-4.9.6/contracts/utils/cryptography/ECDSA.sol";
import {Strings} from "../../contracts/application/vendor/openzeppelin-contracts-4.9.6/contracts/utils/Strings.sol";
import {DemoTokenV1, MembershipReceiptV1} from "../../contracts/application/DemoAssetsV1.sol";
import {DemoV1} from "../../contracts/application/DemoV1.sol";
import {IAdmissionV1} from "../../contracts/application/IAdmissionV1.sol";
import {P256Verifier} from "./P256Verifier.sol";

// TEST ONLY. Authenticated synthetic evidence exercises the common state machine;
// this is not a hardware verifier and is never used by the deployment script.
contract FixtureAdmissionV1 is IAdmissionV1 {
    address immutable root;
    constructor(address r) { root = r; }
    function verify(bytes32 context, bytes calldata proof) external view returns (bytes32) {
        (bytes32 subject, bytes memory sig) = abi.decode(proof, (bytes32, bytes));
        require(ECDSA.recover(keccak256(abi.encode(context, subject)), sig) == root, "fixture proof");
        return subject;
    }
}
contract DemoV1Test is Test {
    event Canary(bytes32 indexed scope, uint64 indexed epoch, bytes32 indexed rawHash, bytes raw);
    DemoV1 demo;
    FixtureAdmissionV1 adapter;
    bytes32 catA;
    bytes32 catB;
    address alice;
    ClaimHandler handler;
    uint256 constant AUTH = 0xA11CE;
    uint256 constant ROOT = 0xBEEF;
    uint256 constant GROUP = 0xC0FFEE;
    uint256 constant APP = 0xC0FFEF;
    uint256 constant GROUP_OVERALL = 0xC0FFF0;
    uint256 constant APP_OVERALL = 0xC0FFF1;
    uint256 constant P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    bytes32 constant SUBJECT = keccak256("instance A1");
    function setUp() public {
        vm.warp(1_800_000_000);
        alice = vm.addr(AUTH);
        demo = new DemoV1(address(this));
        adapter = new FixtureAdmissionV1(vm.addr(ROOT));
        catA = demo.addCategory(keccak256("family A"), keccak256("policy A"), address(adapter), true);
        catB = demo.addCategory(keccak256("family B"), keccak256("policy B"), address(adapter), false);
        demo.setCategoryEnabled(catA, true); demo.setCategoryEnabled(catB, true);
        demo.setPaused(false);
        P256Verifier p = new P256Verifier();
        vm.etch(address(0x100), address(p).code);
        handler = new ClaimHandler(demo, catA);
        targetContract(address(handler));
    }
    function request(DemoV1.Action action) internal view returns (DemoV1.Request memory r) {
        r.action = action; r.category = catA; r.owner = alice; r.memberSigner = alice;
        r.sessionKeyHash = keccak256("fresh ephemeral ECDH pubkey");
        r.nonce = demo.nonces(alice); r.validUntil = uint64(block.timestamp + 60);
        r.epoch = demo.APPLICATION_EPOCH();
    }
    function sig(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest); return abi.encodePacked(r,s,v);
    }
    function evidence(DemoV1.Request memory r, bytes32 subject) internal view returns (bytes memory p, bytes memory ms, bytes memory gs) {
        bytes32 d = demo.contextHash(r);
        p = abi.encode(subject, sig(ROOT, keccak256(abi.encode(d,subject))));
        ms = sig(AUTH, ECDSA.toEthSignedMessageHash(d));
        if (r.action == DemoV1.Action.Bootstrap || r.action == DemoV1.Action.Receipt) {
            (bytes32 x, bytes32 y) = vm.signP256(r.scope == 0 ? GROUP_OVERALL : GROUP,d); gs = abi.encode(x,y);
        }
    }
    function appSig(DemoV1.Request memory r) internal view returns (bytes memory) {
        if (r.action != DemoV1.Action.Bootstrap && r.action != DemoV1.Action.Receipt) return "";
        bytes32 d = demo.contextHash(r);
        bytes32 appDigest = demo.applicationDigest(r.scope, r.epoch, demo.possessionMessage(d));
        return p256Sig(r.scope == 0 ? APP_OVERALL : APP, appDigest, false);
    }
    function p256Sig(uint256 key, bytes32 digest, bool highS) internal pure returns (bytes memory) {
        (bytes32 x, bytes32 y) = vm.signP256(key,digest);
        if (uint256(y) > P256_ORDER / 2) y = bytes32(P256_ORDER - uint256(y));
        if (highS) y = bytes32(P256_ORDER - uint256(y));
        return abi.encode(x,y);
    }
    function run(DemoV1.Request memory r, bytes32 subject) internal returns (bytes32 id) {
        (bytes memory p, bytes memory ms, bytes memory gs) = evidence(r,subject);
        bytes memory asig = appSig(r); vm.prank(alice); id = demo.execute(r,p,ms,gs,asig);
    }
    function bootstrap(bytes32 scope) internal returns (DemoV1.Request memory r) {
        r = request(DemoV1.Action.Bootstrap); r.scope = scope;
        (r.keyX,r.keyY) = vm.publicKeyP256(scope == 0 ? GROUP_OVERALL : GROUP);
        (r.appKeyX,r.appKeyY) = vm.publicKeyP256(scope == 0 ? APP_OVERALL : APP);
        run(r,SUBJECT);
    }
    function test_ClaimPaysAndMintsHistoricalReceipt() public {
        bytes32 id = run(request(DemoV1.Action.Claim),SUBJECT);
        assertEq(demo.token().balanceOf(alice),1 ether);
        assertEq(demo.receipt().ownerOf(uint256(id)),alice);
        assertEq(demo.receipt().categoryOf(uint256(id)),catA);
        assertTrue(demo.isActive(id));
        assertEq(demo.claimCount(),1);
        bytes memory uri=bytes(demo.receipt().tokenURI(uint256(id)));
        bytes memory prefix=bytes("data:application/json;utf8,");
        for (uint256 i; i < prefix.length; ++i) assertEq(uri[i],prefix[i]);
        bytes memory json=new bytes(uri.length-prefix.length);
        for (uint256 i; i < json.length; ++i) json[i]=uri[prefix.length+i];
        string memory image=vm.parseJsonString(string(json),".image");
        assertTrue(bytes(image).length>bytes("data:image/svg+xml;base64,").length);
        assertEq(vm.parseJsonString(string(json),".member"),Strings.toHexString(uint256(id),32));
    }
    function test_DuplicateClaimAndChangedWalletCannotResetSubject() public {
        run(request(DemoV1.Action.Claim),SUBJECT);
        DemoV1.Request memory r = request(DemoV1.Action.Claim);
        (bytes memory p,bytes memory ms,bytes memory gs) = evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
        r.owner = address(99); r.nonce = 0;
        (p,ms,gs) = evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.Unauthorized.selector); vm.prank(r.owner); demo.execute(r,p,ms,gs,"");
        assertEq(demo.nonces(r.owner),0);
    }
    function test_CannotTransferOrApproveNFT() public {
        uint256 id = uint256(run(request(DemoV1.Action.Claim),SUBJECT));
        MembershipReceiptV1 nft = demo.receipt();
        vm.startPrank(alice);
        vm.expectRevert("non-transferable"); nft.transferFrom(alice,address(99),id);
        vm.expectRevert("non-transferable"); nft.approve(address(99),id);
        vm.expectRevert("non-transferable"); nft.setApprovalForAll(address(99),true);
        vm.stopPrank();
    }
    function test_ReplayRejected() public {
        DemoV1.Request memory r = request(DemoV1.Action.Join);
        (bytes memory p,bytes memory ms,bytes memory gs) = evidence(r,SUBJECT);
        vm.prank(alice); demo.execute(r,p,ms,gs,"");
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function test_SessionKeyCommitmentTracksJoinAndRenewalOnly() public {
        DemoV1.Request memory r = request(DemoV1.Action.Join);
        bytes32 id = run(r,SUBJECT);
        assertEq(demo.memberSessionKeyHash(id),r.sessionKeyHash);

        r = request(DemoV1.Action.Join);
        r.sessionKeyHash = keccak256("renewed session key");
        run(r,SUBJECT);
        assertEq(demo.memberSessionKeyHash(id),r.sessionKeyHash);

        DemoV1.Request memory bad = request(DemoV1.Action.Join);
        bad.sessionKeyHash = keccak256("unauthenticated replacement");
        (bytes memory proof,bytes memory memberSig,bytes memory groupSig) = evidence(bad,SUBJECT);
        bad.sessionKeyHash = keccak256("different key after evidence");
        memberSig = sig(AUTH,ECDSA.toEthSignedMessageHash(demo.contextHash(bad)));
        vm.expectRevert("fixture proof"); vm.prank(alice);
        demo.execute(bad,proof,memberSig,groupSig,"");
        assertEq(demo.memberSessionKeyHash(id),r.sessionKeyHash);

        DemoV1.Request memory claim = request(DemoV1.Action.Claim);
        claim.sessionKeyHash = keccak256("claim session key");
        run(claim,SUBJECT);
        assertEq(demo.memberSessionKeyHash(id),claim.sessionKeyHash);

        DemoV1.Request memory duplicate = request(DemoV1.Action.Claim);
        duplicate.sessionKeyHash = keccak256("reverted claim session key");
        (proof,memberSig,groupSig) = evidence(duplicate,SUBJECT);
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice);
        demo.execute(duplicate,proof,memberSig,groupSig,"");
        assertEq(demo.memberSessionKeyHash(id),claim.sessionKeyHash);
    }
    function test_ContextBindsChainAndRegistry() public {
        DemoV1.Request memory r = request(DemoV1.Action.Join);
        bytes32 original = demo.contextHash(r);
        vm.chainId(block.chainid+1); assertTrue(original != demo.contextHash(r));
        DemoV1 other = new DemoV1(address(this)); assertTrue(other.contextHash(r) != demo.contextHash(r));
    }
    function test_TamperedOperationAndSessionRejected() public {
        DemoV1.Request memory r = request(DemoV1.Action.Join);
        (bytes memory p,,) = evidence(r,SUBJECT);
        r.action = DemoV1.Action.Claim;
        (,bytes memory ms,) = evidence(r,SUBJECT);
        vm.expectRevert("fixture proof"); vm.prank(alice); demo.execute(r,p,ms,"","");
        r.action = DemoV1.Action.Join; r.sessionKeyHash = keccak256("attacker channel");
        (,ms,) = evidence(r,SUBJECT);
        vm.expectRevert("fixture proof"); vm.prank(alice); demo.execute(r,p,ms,"","");
    }
    function test_FrontRunnerCannotNameOwner() public {
        DemoV1.Request memory r = request(DemoV1.Action.Claim);
        (bytes memory p,bytes memory ms,bytes memory gs) = evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.Unauthorized.selector); demo.execute(r,p,ms,gs,"");
    }
    function test_ExpiredAndExcessFutureDeadlineRejected() public {
        DemoV1.Request memory r = request(DemoV1.Action.Join);
        r.validUntil = uint64(block.timestamp);
        (bytes memory p,bytes memory ms,bytes memory gs) = evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
        r.validUntil = uint64(block.timestamp+61); (p,ms,gs) = evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function test_DisabledCategoryAndPauseInvalidateMembership() public {
        bytes32 id = run(request(DemoV1.Action.Join),SUBJECT);
        demo.setCategoryEnabled(catA,false); assertFalse(demo.isActive(id));
        demo.setCategoryEnabled(catA,true); assertTrue(demo.isActive(id));
        demo.setPaused(true); assertFalse(demo.isActive(id));
        DemoV1.Request memory r=request(DemoV1.Action.Join);
        (bytes memory p,bytes memory ms,bytes memory gs) = evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.Inactive.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function test_RevokeBlocksFreshEvidence() public {
        bytes32 id = run(request(DemoV1.Action.Join),SUBJECT); demo.revoke(id);
        assertFalse(demo.isActive(id));
        DemoV1.Request memory r = request(DemoV1.Action.Claim);
        (bytes memory p,bytes memory ms,bytes memory gs) = evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.Unauthorized.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
        assertEq(demo.nonces(alice),1);
    }
    function test_RegistryEligibilityPersistsUntilPolicyChanges() public {
        bytes32 id = run(request(DemoV1.Action.Claim),SUBJECT);
        vm.warp(block.timestamp+3600); assertTrue(demo.isActive(id));
        assertEq(demo.receipt().ownerOf(uint256(id)),alice);
        demo.revoke(id); assertFalse(demo.isActive(id));
    }
    function test_BootstrapThenSecondMemberReceipt() public {
        DemoV1.Request memory r=bootstrap(catA);
        r.action=DemoV1.Action.Receipt; r.nonce=demo.nonces(alice); r.envelopeDigest=keccak256("encrypted parcel");
        run(r,keccak256("instance A2"));
        (uint256 x,uint256 y,bytes32 first,bool committed)=demo.sharedKeys(catA);
        assertTrue(committed); assertEq(x,r.keyX); assertEq(y,r.keyY);
        assertEq(first,keccak256(abi.encode(catA,SUBJECT)));
    }
    function test_ConcurrentBootstrapLoserCannotOverwrite() public {
        DemoV1.Request memory r=bootstrap(catA); r.nonce=demo.nonces(alice);
        (bytes memory p,bytes memory ms,bytes memory gs) = evidence(r,keccak256("A2"));
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function test_CrossCategoryAndIneligibleOverallRejected() public {
        DemoV1.Request memory r=bootstrap(catA); r.category=catB; r.nonce=demo.nonces(alice);
        (bytes memory p,bytes memory ms,bytes memory gs)=evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.Unauthorized.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
        r.scope=0; (p,ms,gs)=evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.Unauthorized.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function test_OverallBootstrap() public { bootstrap(0); (,,,bool committed)=demo.sharedKeys(0); assertTrue(committed); }
    function test_SeparateCustodyAndApplicationCommitments() public {
        DemoV1.Request memory r = bootstrap(catA);
        (uint256 cx,uint256 cy,,bool custodyCommitted) = demo.sharedKeys(catA);
        (uint256 ax,uint256 ay,,uint64 epoch,bool appCommitted) = demo.applicationKeys(catA);
        assertTrue(custodyCommitted && appCommitted);
        assertEq(epoch,1);
        assertEq(cx,r.keyX); assertEq(cy,r.keyY);
        assertEq(ax,r.appKeyX); assertEq(ay,r.appKeyY);
        assertTrue(cx != ax || cy != ay);
        r.action=DemoV1.Action.Receipt; r.nonce=demo.nonces(alice);
        r.envelopeDigest=keccak256("parcel"); r.appKeyX ^= 1;
        (bytes memory p,bytes memory ms,bytes memory gs)=evidence(r,keccak256("recipient"));
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function test_ApplicationKeyNeverSignsBareRequestContext() public {
        DemoV1.Request memory r=request(DemoV1.Action.Bootstrap); r.scope=catA;
        (r.keyX,r.keyY)=vm.publicKeyP256(GROUP);
        (r.appKeyX,r.appKeyY)=vm.publicKeyP256(APP);
        (bytes memory p,bytes memory ms,bytes memory gs)=evidence(r,SUBJECT);
        bytes memory bareContextSig=p256Sig(APP,demo.contextHash(r),false);
        vm.expectRevert(DemoV1.InvalidProof.selector); vm.prank(alice);
        demo.execute(r,p,ms,gs,bareContextSig);
        assertEq(demo.nonces(alice),0);
    }
    function test_RejectSameOrReusedScopePublicKey() public {
        DemoV1.Request memory r=request(DemoV1.Action.Bootstrap); r.scope=catA;
        (r.keyX,r.keyY)=vm.publicKeyP256(GROUP);
        r.appKeyX=r.keyX; r.appKeyY=r.keyY;
        (bytes memory p,bytes memory ms,bytes memory gs)=evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
        assertEq(demo.nonces(alice),0);
        r=bootstrap(catA);
        r.scope=0; r.nonce=demo.nonces(alice);
        (p,ms,gs)=evidence(r,keccak256("overall recipient"));
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function test_CanaryValidUnprefixedHighSAndDeduplicated() public {
        bootstrap(catA);
        bytes memory bad=hex"ff00"; // the predicate is raw bytes, not UTF-8 parsing
        bytes32 digest=demo.applicationDigest(catA,1,bad);
        bytes memory high=p256Sig(APP,digest,true);
        vm.expectEmit(true,true,true,true,address(demo));
        emit Canary(catA,1,sha256(bad),bad);
        demo.provideBug(catA,1,bad,high);
        bytes32 reportId=keccak256(abi.encode(catA,uint64(1),sha256(bad)));
        assertTrue(demo.reportedCanary(reportId));
        bytes memory low=p256Sig(APP,digest,false);
        vm.expectRevert(DemoV1.InvalidRequest.selector); demo.provideBug(catA,1,bad,low);
        bytes memory prefixed="No-OEM Graffiti: hello";
        bytes memory prefixedSig=p256Sig(APP,demo.applicationDigest(catA,1,prefixed),false);
        vm.expectRevert(DemoV1.InvalidRequest.selector); demo.provideBug(catA,1,prefixed,prefixedSig);
        assertFalse(demo.reportedCanary(keccak256(abi.encode(catA,uint64(1),sha256(prefixed)))));
        bytes memory another="bad after revocation";
        bytes32 anotherDigest=demo.applicationDigest(catA,1,another);
        bytes memory wrong=p256Sig(GROUP,anotherDigest,false);
        vm.expectRevert(DemoV1.InvalidProof.selector); demo.provideBug(catA,1,another,wrong);
        assertFalse(demo.reportedCanary(keccak256(abi.encode(catA,uint64(1),sha256(another)))));
        bytes memory good=p256Sig(APP,anotherDigest,false);
        vm.expectRevert(DemoV1.InvalidRequest.selector); demo.provideBug(catA,2,another,good);
        demo.setCategoryEnabled(catA,false);
        demo.provideBug(catA,1,another,good); // historical key evidence survives disablement
        bytes memory longBad=new bytes(1025);
        demo.provideBug(catA,1,longBad,p256Sig(APP,demo.applicationDigest(catA,1,longBad),false));
    }
    function test_OverallApplicationKeyCanTriggerCanary() public {
        bootstrap(0);
        bytes memory raw="overall violation";
        bytes memory signature=p256Sig(APP_OVERALL,demo.applicationDigest(0,1,raw),false);
        demo.provideBug(0,1,raw,signature);
        assertTrue(demo.reportedCanary(keccak256(abi.encode(bytes32(0),uint64(1),sha256(raw)))));
    }
    function test_PossessionMessageHasOnlyApprovedRawPrefix() public {
        bytes32 context=bytes32(uint256(0xabcdef));
        bytes memory raw=demo.possessionMessage(context);
        assertEq(raw.length,96);
        assertEq(keccak256(raw),keccak256(bytes("No-OEM Graffiti: key possession 0000000000000000000000000000000000000000000000000000000000abcdef")));
    }
    function test_IndependentApplicationCodecVector() public {
        string memory fixture=vm.readFile("fixtures/application-v1.json");
        vm.chainId(11155111);
        address fixtureAddress=0x1111111111111111111111111111111111111111;
        vm.etch(fixtureAddress,address(demo).code);
        DemoV1 atFixture=DemoV1(fixtureAddress);
        DemoV1.Request memory r;
        r.action=DemoV1.Action.Bootstrap;
        r.category=0x2222222222222222222222222222222222222222222222222222222222222222;
        r.owner=0x3333333333333333333333333333333333333333;
        r.memberSigner=0x4444444444444444444444444444444444444444;
        r.sessionKeyHash=0x5555555555555555555555555555555555555555555555555555555555555555;
        r.nonce=7; r.validUntil=1900000060; r.scope=r.category; r.epoch=1;
        r.keyX=123; r.keyY=456; r.appKeyX=789; r.appKeyY=101112;
        bytes32 context=atFixture.contextHash(r);
        assertEq(context,vm.parseJsonBytes32(fixture,".context_hash"));
        bytes memory raw=atFixture.possessionMessage(context);
        assertEq(raw,vm.parseJsonBytes(fixture,".possession_raw"));
        assertEq(atFixture.applicationDigest(r.scope,r.epoch,raw),vm.parseJsonBytes32(fixture,".possession_digest"));
        bytes memory forbidden=vm.parseJsonBytes(fixture,".forbidden_raw");
        assertEq(atFixture.applicationDigest(r.scope,r.epoch,forbidden),vm.parseJsonBytes32(fixture,".forbidden_digest"));
    }
    function test_MissingP256FailsClosed() public {
        vm.etch(address(0x100),"");
        DemoV1.Request memory r=request(DemoV1.Action.Bootstrap); r.scope=catA;
        (r.keyX,r.keyY)=vm.publicKeyP256(GROUP);
        (bytes memory p,bytes memory ms,bytes memory gs)=evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.InvalidProof.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
        assertEq(demo.nonces(alice),0);
    }
    function test_BadGroupSignatureRollsBackMembershipAndNonce() public {
        DemoV1.Request memory r=request(DemoV1.Action.Bootstrap); r.scope=catA;
        (r.keyX,r.keyY)=vm.publicKeyP256(GROUP);
        (bytes memory p,bytes memory ms,)=evidence(r,SUBJECT);
        vm.expectRevert(DemoV1.InvalidProof.selector); vm.prank(alice); demo.execute(r,p,ms,new bytes(64),"");
        assertEq(demo.nonces(alice),0);
        assertFalse(demo.isActive(keccak256(abi.encode(catA,SUBJECT))));
    }
    function test_AdapterCodeChangeDisablesExistingMembers() public {
        bytes32 id=run(request(DemoV1.Action.Join),SUBJECT);
        vm.etch(address(adapter),hex"00"); assertFalse(demo.isActive(id));
    }
    function test_NoCategoryOverwriteAndNoUnauthorizedAdmin() public {
        vm.expectRevert(DemoV1.InvalidRequest.selector);
        demo.addCategory(keccak256("family A"),keccak256("policy A"),address(adapter),true);
        vm.expectRevert(DemoV1.Unauthorized.selector); vm.prank(alice); demo.setPaused(true);
        vm.expectRevert(DemoV1.InvalidRequest.selector); new DemoV1(address(0));
    }
    function test_FaucetExhaustionRollsBackMintAndNonce() public {
        DemoTokenV1 token = demo.token();
        vm.prank(address(demo)); token.transfer(address(123),10_000 ether);
        DemoV1.Request memory r=request(DemoV1.Action.Claim);
        (bytes memory p,bytes memory ms,bytes memory gs)=evidence(r,SUBJECT);
        vm.expectRevert("ERC20: transfer amount exceeds balance"); vm.prank(alice); demo.execute(r,p,ms,gs,"");
        assertEq(demo.nonces(alice),0); assertEq(demo.claimCount(),0);
        assertFalse(demo.claimed(keccak256(abi.encode(catA,SUBJECT))));
    }
    function testFuzz_SignedContextCannotChangeNonce(uint256 nonce) public {
        vm.assume(nonce!=0);
        DemoV1.Request memory r=request(DemoV1.Action.Join);
        (bytes memory p,bytes memory ms,bytes memory gs)=evidence(r,SUBJECT); r.nonce=nonce;
        vm.expectRevert(DemoV1.InvalidRequest.selector); vm.prank(alice); demo.execute(r,p,ms,gs,"");
    }
    function invariant_FixedSupply() public view { assertEq(demo.token().totalSupply(),10_000 ether); }
    function invariant_PayoutBudget() public view {
        assertLe(demo.claimCount(),10_000);
        assertEq(demo.claimCount(),handler.successfulClaims());
        assertEq(demo.token().balanceOf(address(demo)),(10_000-demo.claimCount())*1 ether);
    }
}

contract ClaimHandler is Test {
    DemoV1 immutable demo;
    bytes32 immutable category;
    uint256 public successfulClaims;
    constructor(DemoV1 d, bytes32 c) { demo=d; category=c; }
    function claim(uint256 seed) external {
        address user=vm.addr(0xA11CE);
        bytes32 subject=keccak256(abi.encode(seed%32));
        DemoV1.Request memory r;
        r.action=DemoV1.Action.Claim; r.category=category; r.owner=user;
        r.memberSigner=user; r.sessionKeyHash=keccak256(abi.encode(seed));
        r.nonce=demo.nonces(user); r.validUntil=uint64(block.timestamp+60); r.epoch=demo.APPLICATION_EPOCH();
        bytes32 d=demo.contextHash(r);
        (uint8 v,bytes32 x,bytes32 y)=vm.sign(0xBEEF,keccak256(abi.encode(d,subject)));
        bytes memory p=abi.encode(subject,abi.encodePacked(x,y,v));
        (v,x,y)=vm.sign(0xA11CE,ECDSA.toEthSignedMessageHash(d));
        vm.prank(user);
        try demo.execute(r,p,abi.encodePacked(x,y,v),"","") returns(bytes32 id) {
            successfulClaims++;
            assertTrue(demo.claimed(id));
            assertEq(demo.receipt().ownerOf(uint256(id)),user);
        } catch { assertTrue(demo.claimed(keccak256(abi.encode(category,subject)))); }
    }
}
