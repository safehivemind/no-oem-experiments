// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {P384} from "./P384.sol";
import {AppleLeaf} from "./AppleLeaf.sol";
import {AppleAuthData} from "./AppleAuthData.sol";

/// Direct certificate/assertion verification against the fixed Apple App
/// Attestation CA 1 key, whose root endorsement is in the deployment manifest.
/// Supported profile: macOS 27, P256 keys, SHA256 CDHash, exact Mac ACL.
contract MacAppAttestV1 {
    address public immutable registry;
    bytes32 public immutable appHash;
    bytes32 public immutable approvedCDHash;
    bytes16 public immutable aaguid;
    uint32 public immutable validationCategory;
    struct Key {uint256 x;uint256 y;uint64 expires;uint32 counter;bool enrolled;}
    mapping(bytes32=>Key) public keys;
    event Enrolled(bytes32 indexed keyId,uint64 expires);
    event Asserted(bytes32 indexed keyId,uint32 counter,bytes32 context);
    constructor(address registry_,bytes32 appHash_,bytes32 cdhash_,bytes16 aaguid_,uint32 category_){
        require(registry_!=address(0) && appHash_!=0 && cdhash_!=0,"empty policy");
        registry=registry_;appHash=appHash_;approvedCDHash=cdhash_;aaguid=aaguid_;validationCategory=category_;
    }
    function enroll(bytes calldata cert,bytes calldata auth,bytes calldata clientData) external returns(bytes32 kid){
        require(clientData.length<=2048 && block.timestamp<=1899590400,"anchor expiry/client data");
        AppleLeaf.Parsed memory leaf=AppleLeaf.parse(cert,0x7d3811d00e402fdff4a937cc5cadf0ad852fb779bdcacb69f996cb599c1c61dd,sha256(abi.encodePacked(auth,sha256(clientData))));
        (,kid)=AppleAuthData.check(auth,appHash,approvedCDHash,aaguid,true,leaf.x,leaf.y,validationCategory);
        require(!keys[kid].enrolled,"already enrolled");
        require(P384.verify(
            0xae5b37a0774d79b2358f40e7d1f22626,
            0xf1c25fef17802deab3826a59874ff8d2ad1525789aa26604191248b63cb96706,
            0x9e98d363bd5e370fbfa08e329e8073a9,
            0x85e7746ea359a2f66f29db32af455e211658d567af9e267eb2614dc21a66ce99,
            uint256(leaf.tbsHash),leaf.rhi,leaf.rlo,leaf.shi,leaf.slo),"Apple certificate signature");
        keys[kid]=Key(leaf.x,leaf.y,leaf.expires,0,true);emit Enrolled(kid,leaf.expires);
    }
    /// proof = abi.encode(keyId, rawAuthenticatorData, signatureR, signatureS).
    /// Expected context is the exact 32-byte client data supplied to App Attest.
    function verify(bytes32 context,bytes calldata proof) external returns(bytes32 kid){
        require(msg.sender==registry,"registry only");
        bytes memory auth;uint256 r;uint256 s;(kid,auth,r,s)=abi.decode(proof,(bytes32,bytes,uint256,uint256));
        Key storage k=keys[kid];require(k.enrolled && block.timestamp<=k.expires && block.timestamp<=1899590400,"key validity");
        (uint32 count,)=AppleAuthData.check(auth,appHash,approvedCDHash,aaguid,false,0,0,validationCategory);
        require(count>k.counter,"assertion replay");
        bytes32 digest=sha256(abi.encodePacked(sha256(abi.encodePacked(auth,sha256(abi.encodePacked(context))))));
        (bool ok,bytes memory result)=address(0x100).staticcall(abi.encode(digest,r,s,k.x,k.y));
        require(ok && result.length==32 && abi.decode(result,(uint256))==1,"assertion signature");
        k.counter=count;emit Asserted(kid,count,context);
    }
}
