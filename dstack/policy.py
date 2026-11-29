"""TLS-RPC chain policy for a frozen DemoV1 deployment and retained peer keys.

This trusts the configured HTTPS RPC's chain view. Untrusted peer public keys
are authenticated against finalized DemoV1 memberSessionKeyHash storage and
the admitted category's fixed family. This is not a light client or a
replacement for KMS allowed-compose/update-policy evidence.
"""
from __future__ import annotations

import time

from web3 import Web3
from eth_utils import keccak
from cryptography.hazmat.primitives.asymmetric import ec

from common.protocol import ACTION_TRANSFER, OVERALL_SCOPE, PeerTranscript, ScopeContext
from common.peer import FAMILIES
from dstack.participant import Denied


REQUEST_FIELDS = (
    'action','category','owner','member_signer','session_key_hash','nonce',
    'valid_until','scope','epoch','key_x','key_y','envelope_digest',
    'app_key_x','app_key_y',
)
REQUEST_TYPE = '(uint8,bytes32,address,address,bytes32,uint256,uint64,bytes32,uint64,uint256,uint256,bytes32,uint256,uint256)'
ABI = [
    {'type':'function','name':'memberSessionKeyHash','stateMutability':'view',
     'inputs':[{'name':'id','type':'bytes32'}], 'outputs':[{'type':'bytes32'}]},
    {'type':'function','name':'contextHash','stateMutability':'view',
     'inputs':[{'name':'r','type':'tuple','components':[
         {'name':name,'type':kind} for name,kind in zip(REQUEST_FIELDS,
         ('uint8','bytes32','address','address','bytes32','uint256','uint64','bytes32','uint64','uint256','uint256','bytes32','uint256','uint256'))]}],
     'outputs':[{'name':'','type':'bytes32'}]},
    *[{'type':'function','name':name,'stateMutability':'view','inputs':inputs,'outputs':outputs}
      for name,inputs,outputs in (
          ('paused',[],[{'type':'bool'}]),
          ('nonces',[{'name':'owner','type':'address'}],[{'type':'uint256'}]),
          ('categories',[{'name':'id','type':'bytes32'}],[{'type':t} for t in ('address','bytes32','bytes32','bytes32','bool','bool')]),
          ('members',[{'name':'id','type':'bytes32'}],[{'type':t} for t in ('address','bytes32','uint64','bool')]),
          ('isActive',[{'name':'id','type':'bytes32'}],[{'type':'bool'}]),
          ('sharedKeys',[{'name':'scope','type':'bytes32'}],[{'type':t} for t in ('uint256','uint256','bytes32','bool')]),
          ('applicationKeys',[{'name':'scope','type':'bytes32'}],[{'type':t} for t in ('uint256','uint256','bytes32','uint64','bool')]),
      )],
]


class Web3ChainPolicy:
    """Fail-closed selected-run policy; requires a pinned deployed runtime."""
    chain_id = 11155111

    def __init__(self, rpc_url: str, application: bytes, runtime_keccak: bytes,
                 run_id: bytes, category: bytes, owner: bytes, *, clock=time.time,
                 max_finalized_age: int = 1200, family: bytes | None = None,
                 category_policy: bytes | None = None,
                 overall_eligible: bool | None = None):
        if not rpc_url.startswith('https://') or len(application)!=20 or len(runtime_keccak)!=32 \
                or len(run_id)!=32 or len(category)!=32 or len(owner)!=20 \
                or not any(run_id) or not any(runtime_keccak):
            raise Denied('incomplete pinned TLS-RPC policy')
        self.application, self.runtime_keccak = application, runtime_keccak
        self.run_id, self.category, self.owner = run_id, category, owner
        self.family, self.category_policy = family, category_policy
        self.overall_eligible = overall_eligible
        self.clock, self.max_finalized_age = clock, max_finalized_age
        self.w3=Web3(Web3.HTTPProvider(rpc_url,request_kwargs={'timeout':10}))
        self.contract=self.w3.eth.contract(address=Web3.to_checksum_address(application),abi=ABI)
        self.local_member: bytes | None = None
        self.local_session_key_hash: bytes | None = None

    def bind_local_member(self, member: bytes, session_key_hash: bytes) -> None:
        if len(member)!=32 or len(session_key_hash)!=32 or not any(session_key_hash):
            raise Denied('invalid local member signing key binding')
        if self.local_member is not None and (self.local_member != member
                or self.local_session_key_hash != session_key_hash):
            raise Denied('policy already bound to another local member')
        self.local_member=member
        self.local_session_key_hash=session_key_hash

    def _finalized(self):
        try:
            if self.w3.eth.chain_id != self.chain_id:
                raise Denied('wrong RPC chain')
            block=self.w3.eth.get_block('finalized')
            if self.clock()-block.timestamp > self.max_finalized_age or block.timestamp > self.clock()+30:
                raise Denied('finalized chain view too stale or future')
            code=self.w3.eth.get_code(self.contract.address,block_identifier=block.number)
            if Web3.keccak(code)!=self.runtime_keccak:
                raise Denied('application runtime hash differs')
            return block
        except Denied:
            raise
        except Exception as exc:
            raise Denied('TLS-RPC finalized policy unavailable') from exc

    def _call(self, fn, block):
        try:
            number=getattr(block,'number',block)
            return fn.call(block_identifier=number)
        except Exception as exc:
            raise Denied('TLS-RPC contract read failed') from exc

    def _category(self, block):
        c=self._call(self.contract.functions.categories(self.category),block)
        if not c[5] or c[0]=='0x0000000000000000000000000000000000000000':
            raise Denied('category disabled or missing')
        if self.family is not None and (bytes(c[2]) != self.family or bytes(c[3]) != self.category_policy
                or c[4] is not self.overall_eligible):
            raise Denied('category differs from measured semantic policy')
        return c

    def _local_key_active(self, block) -> None:
        if self.local_member is None or self.local_session_key_hash is None \
                or not self._call(self.contract.functions.isActive(self.local_member),block) \
                or self._call(self.contract.functions.memberSessionKeyHash(self.local_member),block)!=self.local_session_key_hash:
            raise Denied('local member key not active in finalized policy')

    def admission_context(self, request: dict, signer: bytes) -> bytes:
        if set(request)!=set(REQUEST_FIELDS):
            raise Denied('noncanonical application request fields')
        block=self._finalized()
        if self._call(self.contract.functions.paused(),block):
            raise Denied('application paused')
        category=self._category(block)
        if request['category']!=self.category or request['owner']!=self.owner \
                or request['member_signer']!=signer or request['epoch']!=1:
            raise Denied('request identity, category or epoch mismatch')
        # The 60-second request window is shorter than L1 finality. Plan the
        # nonce from the trusted HTTPS RPC's latest state; on-chain execute is
        # the final exact-nonce arbiter. Authorization still uses finalized state.
        if request['nonce']!=self._call(self.contract.functions.nonces(Web3.to_checksum_address(self.owner)),'latest'):
            raise Denied('request nonce differs from latest chain state')
        now=int(self.clock())
        if not now < request['valid_until'] <= now+60 \
                or not any(request['session_key_hash']):
            raise Denied('request deadline or session binding invalid')
        action=request['action']
        if action in (0,1):
            if request['scope']!=OVERALL_SCOPE or any(request[k] for k in ('key_x','key_y','app_key_x','app_key_y')) \
                    or any(request['envelope_digest']):
                raise Denied('join/claim contains scope-key data')
        elif action in (2,3):
            if request['scope']==OVERALL_SCOPE and not category[4]:
                raise Denied('category not eligible for overall scope')
            if request['scope'] not in (OVERALL_SCOPE,self.category):
                raise Denied('wrong scope')
        else:
            raise Denied('unsupported application action')
        values=[]
        for name in REQUEST_FIELDS:
            value=request[name]
            values.append(Web3.to_checksum_address(value) if name in ('owner','member_signer') else value)
        digest=self._call(self.contract.functions.contextHash(tuple(values)),block)
        return bytes(digest)

    def peer_key(self, transcript: PeerTranscript, local_member: bytes,
                 peer_public_key: bytes) -> tuple[bytes,str]:
        if transcript.chain_id!=self.chain_id or transcript.application!=self.application \
                or transcript.run_id!=self.run_id or transcript.expiry < self.clock():
            raise Denied('peer transcript outside pinned run')
        if transcript.sender_member==local_member:
            peer_id, peer_category=transcript.recipient_member,transcript.recipient_category
        elif transcript.recipient_member==local_member:
            peer_id, peer_category=transcript.sender_member,transcript.sender_category
        else:
            raise Denied('local member missing from transcript')
        finalized=self._finalized()
        if transcript.policy_block_number > finalized.number:
            raise Denied('peer policy block not finalized')
        block=self.w3.eth.get_block(transcript.policy_block_number)
        if bytes(block.hash)!=transcript.policy_block_hash or self.clock()-block.timestamp>self.max_finalized_age:
            raise Denied('peer policy block stale or mismatched')
        member=self._call(self.contract.functions.members(peer_id),block.number)
        if member[1]!=peer_category or member[3] or not self._call(self.contract.functions.isActive(peer_id),block.number):
            raise Denied('peer not eligible in selected policy state')
        local=self._call(self.contract.functions.members(local_member),block.number)
        if local[1]!=self.category or local[3] or not self._call(self.contract.functions.isActive(local_member),block.number):
            raise Denied('local member not eligible in selected policy state')
        if not self._call(self.contract.functions.isActive(peer_id),finalized.number):
            raise Denied('peer no longer eligible in latest finalized policy')
        if not self._call(self.contract.functions.isActive(local_member),finalized.number):
            raise Denied('local member no longer eligible in latest finalized policy')
        peer_c=self._call(self.contract.functions.categories(peer_category),block.number)
        if transcript.scope != OVERALL_SCOPE and \
                (transcript.scope != self.category or peer_category != self.category):
            raise Denied('category seed transfer requires same admitted category')
        curve=FAMILIES.get(bytes(peer_c[2]))
        if curve is None or len(peer_public_key)!=curve[1] or \
                (curve[0]=='secp256k1' and peer_public_key[0] not in (2,3)) or \
                (curve[0]=='p256' and peer_public_key[0]!=4):
            raise Denied('peer signing key does not match admitted family')
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1() if curve[0]=='secp256k1' else ec.SECP256R1(),peer_public_key)
        except ValueError as exc:
            raise Denied('invalid peer signing key point') from exc
        key_hash=keccak(peer_public_key)
        if self._call(self.contract.functions.memberSessionKeyHash(peer_id),block.number)!=key_hash \
                or self._call(self.contract.functions.memberSessionKeyHash(peer_id),finalized.number)!=key_hash:
            raise Denied('peer key is not retained in finalized admission')
        if self.local_member != local_member:
            raise Denied('local member differs from bound identity')
        self._local_key_active(block.number)
        self._local_key_active(finalized.number)
        if transcript.action==ACTION_TRANSFER and transcript.scope==OVERALL_SCOPE:
            if not peer_c[4]:
                raise Denied('peer category is not overall eligible')
        return peer_public_key,curve[0]

    def authorize_scope(self, context: ScopeContext, *, bootstrap: bool) -> tuple[bytes,bytes] | None:
        if context.chain_id!=self.chain_id or context.application!=self.application or context.epoch!=1:
            raise Denied('wrong scope context')
        if context.scope not in (OVERALL_SCOPE,self.category):
            raise Denied('scope outside local category')
        block=self._finalized();category=self._category(block)
        if context.scope==OVERALL_SCOPE and not category[4]:
            raise Denied('local category is not overall eligible')
        if self.local_member is None or not self._call(self.contract.functions.isActive(self.local_member),block.number):
            # First holder may need a fresh Join before bootstrap; no implicit
            # admission follows from owning a local seed.
            raise Denied('local member not active in finalized policy')
        self._local_key_active(block.number)
        c=self._call(self.contract.functions.sharedKeys(context.scope),block.number)
        a=self._call(self.contract.functions.applicationKeys(context.scope),block.number)
        if c[3]!=a[4] or (a[4] and a[3]!=1):
            raise Denied('custody/application commitment mismatch')
        if not c[3]:return None
        custody=b'\x04'+int(c[0]).to_bytes(32,'big')+int(c[1]).to_bytes(32,'big')
        application=b'\x04'+int(a[0]).to_bytes(32,'big')+int(a[1]).to_bytes(32,'big')
        return custody,application
