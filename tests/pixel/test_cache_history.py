"""Synthetic historical state adapter for Pixel cache replay; no live chain."""
from __future__ import annotations

from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
import unittest

from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from common.pixel_admission import FAMILY, _ca, _leaf, _proof, _validity, verify_pixel_admission_proof
from common.pixel_cache_history import replay_pixel_cache
from common.measured_peer_evidence import MeasuredPeerView
from common.run_evidence import MissingMeasuredEvidence
from tests.pixel.test_admission_offline import PixelAdmissionOfflineTests, certificate


def hx(value):
    return "0x" + value.hex()


class FakeHistoricalPixelView:
    def __init__(self, fixture, proof, codes, *, old_root, new_root, snapshot_hash):
        self.fixture = fixture
        self.codes = codes
        self.old_root, self.new_root = old_root, new_root
        self.snapshot_hash = snapshot_hash
        self.block_hash = bytes([0x44]) * 32
        self.calls = []
        self.route_bad = False
        self.trusted = True
        self.revoked = set()
        self.records = {}
        _request, _peer, node_chain, image_chain, _signatures = _proof(proof)
        self.serials = []
        for chain in (node_chain, image_chain):
            h = [keccak(cert) for cert in chain]
            _cert, leaf_serial, *_ = _leaf(chain[0])
            _ca1, serial1, _path1, *_rest1, validity1 = _ca(chain[1])
            _ca2, serial2, _path2, *_rest2, validity2 = _ca(chain[2])
            _root, root_serial, *_ = _ca(chain[3])
            old = h[3] == old_root
            for table, key, parent, serial, validity in (
                    ("tier1", h[1], h[2], serial1, validity1),
                    ("tier2", h[2], h[3], serial2, validity2)):
                before, after = _validity(validity)
                self.records[(table, key)] = (parent, keccak(serial),
                    keccak(root_serial), int(before.timestamp()),
                    int(after.timestamp()), old, True)
            self.serials.extend((leaf_serial, serial1, serial2, root_serial))

    def _ref(self, block_hash):
        assert block_hash == self.block_hash
        return {"blockHash": hx(block_hash), "requireCanonical": True}

    def _code(self, address, block_hash):
        assert block_hash == self.block_hash
        return self.codes[address.lower()]

    def _call(self, function, category, block_hash):
        assert function == "categories(bytes32)" and category == self.fixture.category
        assert block_hash == self.block_hash
        return abi_encode(["address", "bytes32", "bytes32", "bytes32", "bool", "bool"],
                          [hx(self.fixture.adapter), keccak(self.codes[hx(self.fixture.adapter)]),
                           bytes(32) if self.route_bad else FAMILY,
                           self.fixture.policy, False, True])

    def _rpc_bytes(self, method, params):
        assert method == "eth_call" and params[1] == self._ref(self.block_hash)
        address = params[0]["to"].lower()
        data = bytes.fromhex(params[0]["data"][2:])
        selector = data[:4]
        self.calls.append((address, selector, data[4:]))
        f = self.fixture
        adapter, verifier, cache = hx(f.adapter), hx(bytes([0x35]) * 20), hx(bytes([0x36]) * 20)
        getters = {
            (adapter, "application()", "address"): hx(f.app),
            (adapter, "evidenceVerifier()", "address"): verifier,
            (adapter, "verifierCodeHash()", "bytes32"): keccak(self.codes[verifier]),
            (adapter, "acceptedBootHash()", "bytes32"): f.boot,
            (adapter, "acceptedPolicyDigest()", "bytes32"): f.policy,
            (verifier, "application()", "address"): hx(f.app),
            (verifier, "issuerCache()", "address"): cache,
            (verifier, "issuerCacheCodeHash()", "bytes32"): keccak(self.codes[cache]),
            (verifier, "acceptedBootHash()", "bytes32"): f.boot,
            (verifier, "acceptedSigningCertDigest()", "bytes32"): f.signer,
            (verifier, "acceptedPolicyDigest()", "bytes32"): f.policy,
            (cache, "oldFactoryRootHash()", "bytes32"): self.old_root,
            (cache, "newRkpRootHash()", "bytes32"): self.new_root,
            (cache, "revocationSnapshotSha256()", "bytes32"): self.snapshot_hash,
        }
        for (wanted_address, signature, kind), value in getters.items():
            if address == wanted_address and selector == keccak(text=signature)[:4]:
                return abi_encode([kind], [value])
        if address == cache:
            key = abi_decode(["bytes32"], data[4:])[0]
            for table in ("tier1", "tier2"):
                if selector == keccak(text=table + "(bytes32)")[:4]:
                    return abi_encode(["bytes32", "bytes32", "bytes32",
                                       "uint64", "uint64", "bool", "bool"],
                                      self.records[(table, key)])
            if selector == keccak(text="isTrustedTier1(bytes32)")[:4]:
                return abi_encode(["bool"], [self.trusted])
            if selector == keccak(text="revokedSerialHash(bytes32)")[:4]:
                return abi_encode(["bool"], [key in self.revoked])
        raise AssertionError("unexpected historical Pixel query")


class PixelCacheHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        PixelAdmissionOfflineTests.setUpClass()

    def setUp(self):
        self.f = PixelAdmissionOfflineTests()
        self.proof = self.f.proof()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        addresses = (hx(self.f.adapter), hx(bytes([0x35]) * 20), hx(bytes([0x36]) * 20))
        self.codes = dict(zip(addresses, (b"adapter-runtime", b"verifier-runtime", b"cache-runtime")))
        contracts = {}
        for label, address in zip(("adapter", "verifier", "cache"), addresses):
            path = label + ".bin"
            (self.root / path).write_bytes(self.codes[address])
            contracts[label] = {"address": address, "runtime": {
                "path": path, "sha256": hx(hashlib.sha256(self.codes[address]).digest())}}
        (self.root / "snapshot.json").write_bytes(self.f.snapshot)
        (self.root / "old-root.der").write_bytes(self.f.root)
        contracts["old_root_der"] = {"path": "old-root.der",
            "sha256": hx(hashlib.sha256(self.f.root).digest())}
        contracts["revocation_snapshot"] = {
            "path": "snapshot.json", "sha256": hx(hashlib.sha256(self.f.snapshot).digest()),
            "observed_at_unix": int(self.f.now.timestamp()) - 60,
            "max_age_seconds": 3600}
        self.pin = {"application": hx(self.f.app), "adapter": hx(self.f.adapter),
                    "category": hx(self.f.category), "policy_digest": hx(self.f.policy),
                    "boot_hash": hx(self.f.boot),
                    "signing_cert_digest": hx(self.f.signer),
                    "old_root_hash": hx(keccak(self.f.root)),
                    "new_root_hash": hx(bytes(32)), "pixel_chain": contracts}
        self.view = FakeHistoricalPixelView(self.f, self.proof, self.codes,
            old_root=keccak(self.f.root), new_root=bytes(32),
            snapshot_hash=hashlib.sha256(self.f.snapshot).digest())

    def replay(self):
        return replay_pixel_cache(self.view, root=self.root, pin=self.pin,
                                  proof=self.proof, block_hash=self.view.block_hash,
                                  block_timestamp=int(self.f.now.timestamp()))

    def test_selected_cache_and_proof_replay(self):
        cache = self.replay()
        self.assertEqual(len(cache.cache_records), 1)
        result = verify_pixel_admission_proof(
            self.proof, expected_context=self.f.context,
            expected_request_abi=self.f.request_abi,
            application=self.f.app, adapter=self.f.adapter,
            policy_digest=self.f.policy, boot_hash=self.f.boot,
            signing_cert_digest=self.f.signer,
            old_root_hash=cache.old_root_hash, new_root_hash=cache.new_root_hash,
            cache_records=cache.cache_records,
            revocation_snapshot=cache.revocation_snapshot,
            revocation_snapshot_sha256=cache.revocation_snapshot_sha256,
            observed_at=cache.observed_at)
        self.assertEqual(result.request_abi, self.f.request_abi)
        self.assertTrue(self.view.calls)

    def test_pixel_wrapper_binds_selected_raw_proof_to_claim_but_profile_missing(self):
        member = self.f.check().member_id
        entry = {"chain_evidence": {"transaction_hash": "synthetic-only"}}
        executed = {"request_abi": self.f.request_abi, "proof": self.proof,
                    "member_signature": bytes(64), "context": self.f.context,
                    "block_hash": self.view.block_hash,
                    "block_timestamp": int(self.f.now.timestamp())}
        self.view.claim = lambda role, supplied, selected: executed
        pin = dict(self.pin, member_id=hx(member))
        wrapper = MeasuredPeerView(self.view, root=self.root,
            pins={"pixel": pin}, admissions={"pixel": {"proof": hx(self.proof)}},
            run={"claims": {"pixel": entry}})
        self.assertEqual(wrapper._admitted("pixel")[0], member)
        wrapper.claim("pixel", entry, member)
        self.assertIn("pixel", wrapper.admission_results)
        with self.assertRaisesRegex(MissingMeasuredEvidence, "selected measured source/build profile absent"):
            wrapper._profile("pixel", self.f.boot)
        changed = MeasuredPeerView(self.view, root=self.root,
            pins={"pixel": pin}, admissions={"pixel": {"proof": hx(self.proof[:-1] + b"\x00")}},
            run={"claims": {"pixel": entry}})
        with self.assertRaises(ValueError):
            changed._admitted("pixel")

    def test_route_runtime_record_and_revocation_mutations_fail(self):
        self.view.route_bad = True
        with self.assertRaisesRegex(ValueError, "category route differs"):
            self.replay()
        self.view.route_bad = False
        original_code = self.codes[hx(self.f.adapter)]
        self.view.codes[hx(self.f.adapter)] = b"changed"
        with self.assertRaisesRegex(ValueError, "runtime artifact"):
            self.replay()
        self.view.codes[hx(self.f.adapter)] = original_code
        key = next(key for key in self.view.records if key[0] == "tier1")
        original = self.view.records[key]
        for slot in (0, 1, 3):
            changed = list(original)
            changed[slot] = bytes(32) if slot < 2 else changed[slot] + 1
            self.view.records[key] = tuple(changed)
            with self.subTest(slot=slot), self.assertRaisesRegex(ValueError, "cache record differs"):
                self.replay()
        self.view.records[key] = original
        for serial in (self.view.serials[0], self.view.serials[3]):
            self.view.revoked.add(keccak(serial))
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "revoked"):
                self.replay()
            self.view.revoked.clear()

    def test_snapshot_age_future_and_hash_fail(self):
        selected = self.pin["pixel_chain"]["revocation_snapshot"]
        original = selected["observed_at_unix"]
        for value in (original - 4000, original + 120):
            selected["observed_at_unix"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "freshness"):
                self.replay()
        selected["observed_at_unix"] = original
        self.view.snapshot_hash = bytes(32)
        with self.assertRaisesRegex(ValueError, "snapshot digest differs"):
            self.replay()
        self.view.snapshot_hash = hashlib.sha256(self.f.snapshot).digest()
        (self.root / "old-root.der").write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "selected SHA-256"):
            self.replay()

    def test_expired_new_root_still_uses_registered_cache_time(self):
        expired = certificate(self.f.root_key, self.f.root_key, 'root', 'root', 1,
                              self.f.now - timedelta(days=2), ca=2)
        self.proof = self.f.proof(root=expired)
        self.pin["new_root_hash"] = hx(keccak(expired))
        (self.root / "new-root.der").write_bytes(expired)
        self.pin["pixel_chain"]["new_root_der"] = {
            "path": "new-root.der", "sha256": hx(hashlib.sha256(expired).digest())}
        self.view = FakeHistoricalPixelView(self.f, self.proof, self.codes,
            old_root=keccak(self.f.root), new_root=keccak(expired),
            snapshot_hash=hashlib.sha256(self.f.snapshot).digest())
        cache = self.replay()
        self.assertIn(keccak(self.f.tier1), cache.cache_records)


if __name__ == "__main__":
    unittest.main()
