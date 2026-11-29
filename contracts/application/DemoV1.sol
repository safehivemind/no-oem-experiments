// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {ECDSA} from "./vendor/openzeppelin-contracts-4.9.6/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "./vendor/openzeppelin-contracts-4.9.6/contracts/security/ReentrancyGuard.sol";
import {IAdmissionV1} from "./IAdmissionV1.sol";
import {DemoTokenV1, MembershipReceiptV1} from "./DemoAssetsV1.sol";

/// Fresh-run application candidate. Every member action requires policy-specific
/// evidence. No permit signer, cached-membership authorization, or plaintext mailbox.
contract DemoV1 is ReentrancyGuard {
    uint64 public constant APPLICATION_EPOCH = 1;
    uint256 internal constant P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    bytes17 internal constant GRAFFITI_PREFIX = "No-OEM Graffiti: ";
    bytes16 internal constant HEX = "0123456789abcdef";
    enum Action { Join, Claim, Bootstrap, Receipt }
    struct Category {
        address adapter;
        bytes32 adapterCodeHash;
        bytes32 family;
        bytes32 policy;
        bool overallEligible;
        bool enabled;
    }
    struct Request {
        Action action;
        bytes32 category;
        address owner;
        address memberSigner;
        bytes32 sessionKeyHash;
        uint256 nonce;
        uint64 validUntil;
        bytes32 scope; // zero = overall; otherwise category id
        uint64 epoch;
        uint256 keyX;
        uint256 keyY;
        bytes32 envelopeDigest;
        uint256 appKeyX;
        uint256 appKeyY;
    }
    struct Member { address owner; bytes32 category; uint64 lastChecked; bool revoked; }
    struct SharedKey { uint256 x; uint256 y; bytes32 bootstrapMember; bool committed; }
    struct ApplicationKey { uint256 x; uint256 y; bytes32 bootstrapMember; uint64 epoch; bool committed; }
    address public immutable owner;
    DemoTokenV1 public immutable token;
    MembershipReceiptV1 public immutable receipt;
    bool public paused = true;
    mapping(bytes32 => Category) public categories;
    mapping(bytes32 => Member) public members;
    mapping(address => uint256) public nonces;
    mapping(bytes32 => bool) public claimed;
    mapping(bytes32 => SharedKey) public sharedKeys;
    mapping(bytes32 => ApplicationKey) public applicationKeys;
    mapping(bytes32 => bool) public usedScopePublicKeys;
    mapping(bytes32 => bool) public reportedCanary;
    uint256 public claimCount;
    /// Latest session key hash authenticated by a successful adapter-verified action.
    /// Peers must still verify the attested code bound this to its actual session key.
    mapping(bytes32 => bytes32) public memberSessionKeyHash;
    event CategoryAdded(bytes32 indexed category, bytes32 family, bytes32 policy, address adapter, bytes32 codeHash, bool overallEligible);
    event CategoryEnabled(bytes32 indexed category, bool enabled);
    event Paused(bool paused);
    event Revoked(bytes32 indexed member);
    event Checked(bytes32 indexed member, bytes32 indexed category, address indexed owner, bytes32 context, bytes32 sessionKeyHash);
    event Claimed(bytes32 indexed member, address indexed recipient);
    event Bootstrapped(bytes32 indexed scope, bytes32 indexed member, uint256 x, uint256 y);
    event KeyReceipt(bytes32 indexed scope, bytes32 indexed member, bytes32 envelopeDigest, bytes32 context);
    event ApplicationKeyCommitted(bytes32 indexed scope, bytes32 indexed member, uint64 epoch, uint256 x, uint256 y);
    event Canary(bytes32 indexed scope, uint64 indexed epoch, bytes32 indexed rawHash, bytes raw);
    error Unauthorized();
    error InvalidRequest();
    error Inactive();
    error InvalidProof();
    modifier onlyOwner() { if (msg.sender != owner) revert Unauthorized(); _; }
    constructor(address admin) {
        if (admin == address(0)) revert InvalidRequest();
        owner = admin;
        token = new DemoTokenV1();
        receipt = new MembershipReceiptV1();
    }
    function addCategory(bytes32 family, bytes32 policy, address adapter, bool overallEligible) external onlyOwner returns (bytes32 id) {
        if (family == 0 || policy == 0 || adapter.code.length == 0) revert InvalidRequest();
        id = keccak256(abi.encode(uint256(1), family, policy));
        if (categories[id].adapter != address(0)) revert InvalidRequest();
        // Adapter must have immutable semantics; proxies are outside this policy.
        categories[id] = Category(adapter, adapter.codehash, family, policy, overallEligible, false);
        emit CategoryAdded(id, family, policy, adapter, adapter.codehash, overallEligible);
    }
    function setCategoryEnabled(bytes32 id, bool enabled) external onlyOwner {
        if (categories[id].adapter == address(0)) revert InvalidRequest();
        categories[id].enabled = enabled;
        emit CategoryEnabled(id, enabled);
    }
    function setPaused(bool value) external onlyOwner { paused = value; emit Paused(value); }
    function revoke(bytes32 id) external onlyOwner { members[id].revoked = true; emit Revoked(id); }
    function isActive(bytes32 id) external view returns (bool) {
        Member memory m = members[id];
        Category memory c = categories[m.category];
        // Registry eligibility only. A peer action still needs fresh evidence and
        // signed challenges; lastChecked is historical observation metadata.
        return !paused && m.owner != address(0) && !m.revoked && c.enabled
            && c.adapter.codehash == c.adapterCodeHash;
    }
    function contextHash(Request calldata r) public view returns (bytes32) {
        return keccak256(abi.encode("NO_OEM_APPLICATION_V1", block.chainid, address(this), r));
    }
    function execute(Request calldata r, bytes calldata proof, bytes calldata memberSignature,
        bytes calldata groupSignature, bytes calldata appSignature)
        external nonReentrant returns (bytes32 id)
    {
        Category memory c = categories[r.category];
        if (paused || !c.enabled || c.adapter.code.length == 0 || c.adapter.codehash != c.adapterCodeHash) revert Inactive();
        if (msg.sender != r.owner || r.memberSigner == address(0)) revert Unauthorized();
        if (r.epoch != APPLICATION_EPOCH || r.nonce != nonces[r.owner] || r.validUntil <= block.timestamp || r.validUntil > block.timestamp + 60
            || r.sessionKeyHash == 0 || proof.length > 32768) revert InvalidRequest();
        bytes32 digest = contextHash(r);
        if (ECDSA.recover(ECDSA.toEthSignedMessageHash(digest), memberSignature) != r.memberSigner) revert InvalidProof();
        nonces[r.owner]++;
        bytes32 subject = IAdmissionV1(c.adapter).verify(digest, proof);
        if (subject == 0) revert InvalidProof();
        id = keccak256(abi.encode(r.category, subject));
        Member storage m = members[id];
        if (m.revoked || (m.owner != address(0) && m.owner != r.owner)) revert Unauthorized();
        m.owner = r.owner;
        m.category = r.category;
        m.lastChecked = uint64(block.timestamp);
        memberSessionKeyHash[id] = r.sessionKeyHash;
        emit Checked(id, r.category, r.owner, digest, r.sessionKeyHash);
        if (r.action == Action.Join || r.action == Action.Claim) {
            if (r.scope != 0 || r.keyX != 0 || r.keyY != 0 || r.appKeyX != 0 || r.appKeyY != 0
                || r.envelopeDigest != 0 || groupSignature.length != 0 || appSignature.length != 0) revert InvalidRequest();
            if (r.action == Action.Claim) {
                if (claimed[id]) revert InvalidRequest();
                claimed[id] = true;
                claimCount++;
                receipt.mint(r.owner, uint256(id), r.category);
                require(token.transfer(r.owner, 1 ether), "transfer failed");
                emit Claimed(id, r.owner);
            }
        } else {
            if (r.scope == 0 ? !c.overallEligible : r.scope != r.category) revert Unauthorized();
            SharedKey storage k = sharedKeys[r.scope];
            ApplicationKey storage a = applicationKeys[r.scope];
            if (r.action == Action.Bootstrap) {
                if (k.committed || a.committed || r.envelopeDigest != 0) revert InvalidRequest();
                bytes32 custodyId = keccak256(abi.encode(r.keyX, r.keyY));
                bytes32 appId = keccak256(abi.encode(r.appKeyX, r.appKeyY));
                if (custodyId == appId || usedScopePublicKeys[custodyId] || usedScopePublicKeys[appId]) revert InvalidRequest();
                _groupProof(digest, r.keyX, r.keyY, groupSignature);
                _appProof(_applicationDigest(r.scope, r.epoch, possessionMessage(digest)),
                    r.appKeyX, r.appKeyY, appSignature);
                usedScopePublicKeys[custodyId] = true;
                usedScopePublicKeys[appId] = true;
                k.x = r.keyX; k.y = r.keyY; k.bootstrapMember = id; k.committed = true;
                a.x = r.appKeyX; a.y = r.appKeyY; a.bootstrapMember = id; a.epoch = APPLICATION_EPOCH; a.committed = true;
                emit Bootstrapped(r.scope, id, r.keyX, r.keyY);
                emit ApplicationKeyCommitted(r.scope, id, APPLICATION_EPOCH, r.appKeyX, r.appKeyY);
            } else {
                if (!k.committed || !a.committed || r.keyX != k.x || r.keyY != k.y
                    || r.appKeyX != a.x || r.appKeyY != a.y || r.envelopeDigest == 0) revert InvalidRequest();
                _groupProof(digest, k.x, k.y, groupSignature);
                _appProof(_applicationDigest(r.scope, r.epoch, possessionMessage(digest)),
                    a.x, a.y, appSignature);
                emit KeyReceipt(r.scope, id, r.envelopeDigest, digest);
            }
        }
    }
    function _groupProof(bytes32 digest, uint256 x, uint256 y, bytes calldata signature) internal view {
        if (signature.length != 64) revert InvalidProof();
        (bytes32 r, bytes32 s) = abi.decode(signature, (bytes32, bytes32));
        // Native RIP-7212. Missing precompile and malformed return fail closed.
        (bool ok, bytes memory result) = address(0x100).staticcall(abi.encode(digest, r, s, x, y));
        if (!ok || result.length != 32 || abi.decode(result, (uint256)) != 1) revert InvalidProof();
    }

    /// A historical key violation remains reportable after category disablement.
    /// This proves a signature exists, not when the private key signed the bytes.
    function provideBug(bytes32 scope, uint64 epoch, bytes calldata raw, bytes calldata signature) external {
        ApplicationKey memory a = applicationKeys[scope];
        if (!a.committed || epoch != a.epoch) revert InvalidRequest();
        bytes32 digest = _applicationDigest(scope, epoch, raw);
        _appProof(digest, a.x, a.y, signature);
        if (_hasGraffitiPrefix(raw)) revert InvalidRequest();
        bytes32 rawHash = sha256(raw);
        bytes32 reportId = keccak256(abi.encode(scope, epoch, rawHash));
        if (reportedCanary[reportId]) revert InvalidRequest();
        reportedCanary[reportId] = true;
        emit Canary(scope, epoch, rawHash, raw);
    }

    function applicationDigest(bytes32 scope, uint64 epoch, bytes memory raw) public view returns (bytes32) {
        return _applicationDigest(scope, epoch, raw);
    }

    function _applicationDigest(bytes32 scope, uint64 epoch, bytes memory raw) internal view returns (bytes32) {
        return sha256(abi.encodePacked("No-OEM Graffiti v1", uint256(block.chainid), address(this),
            scope, epoch, sha256(raw)));
    }

    function possessionMessage(bytes32 context) public pure returns (bytes memory) {
        bytes memory raw = new bytes(32 + 64); // 32-byte ASCII prefix plus 64 lowercase hex digits
        bytes memory prefix = "No-OEM Graffiti: key possession ";
        for (uint256 i; i < prefix.length; ++i) raw[i] = prefix[i];
        for (uint256 i; i < 32; ++i) {
            uint8 b = uint8(context[i]);
            raw[32 + 2 * i] = HEX[b >> 4];
            raw[33 + 2 * i] = HEX[b & 0x0f];
        }
        return raw;
    }

    function _hasGraffitiPrefix(bytes calldata raw) internal pure returns (bool) {
        if (raw.length < 17) return false;
        for (uint256 i; i < 17; ++i) if (raw[i] != GRAFFITI_PREFIX[i]) return false;
        return true;
    }

    function _appProof(bytes32 digest, uint256 x, uint256 y, bytes calldata signature) internal view {
        if (signature.length != 64) revert InvalidProof();
        (bytes32 r, bytes32 s) = abi.decode(signature, (bytes32, bytes32));
        if (uint256(r) == 0 || uint256(r) >= P256_ORDER || uint256(s) == 0 || uint256(s) >= P256_ORDER) revert InvalidProof();
        // The program emits low-S, but a high-S twin is still a valid signature
        // and must remain admissible evidence of a canary violation.
        if (uint256(s) > P256_ORDER / 2) s = bytes32(P256_ORDER - uint256(s));
        (bool ok, bytes memory result) = address(0x100).staticcall(abi.encode(digest, r, s, x, y));
        if (!ok || result.length != 32 || abi.decode(result, (uint256)) != 1) revert InvalidProof();
    }
}
