"""Replay public historical SiMG301 Join proof; it is not a live admission."""
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID
from eth_abi import decode as abi_decode, encode as abi_encode

from common.dstack_admission import REQUEST_TYPES
from common.silabs_admission import verify_admission_proof


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = json.loads((ROOT / 'fixtures/silabs/context-v1-join-final2-20260923.json').read_text())
ADAPTER = json.loads((ROOT / 'config/deployments/silabs_adapter.json').read_text())
APP, ROOT_PIN, LIFECYCLE, AROT = ADAPTER['constructor_args']
CATEGORY = ADAPTER['category']
SESSION = bytes.fromhex(
    '04f18817fc23d4f4dbdd9c60ba3e04a2a17bb5b16c5950162acb98d4bcc0386'
    'efab16d777ea46f144b67497ebf4934ff48a5ad26cbc911b0e575919215aaf43c23')
REQUEST = (0, bytes.fromhex(CATEGORY[2:]), '0x' + '33' * 20,
           '0x6813eb9362372eef6200f3b1dbc3f819671cba69',
           bytes.fromhex('2800593b902f52a9cd9267d82e6b6cc638d6bcf7f0e5ef2a727d867312f9beca'),
           0, 1790195342, bytes(32), 1, 0, 0, bytes(32), 0, 0)


def check(**overrides):
    arguments = dict(proof=FIXTURE['proof'], expected_context=FIXTURE['expectedContext'],
                     application=APP, category=CATEGORY, root_fingerprint=ROOT_PIN,
                     firmware_measurement=AROT, lifecycle=LIFECYCLE, evidence_time=REQUEST[6],
                     request_abi=abi_encode(REQUEST_TYPES, REQUEST), session_public=SESSION)
    arguments.update(overrides)
    return verify_admission_proof(**arguments)


class SilabsAdmissionOfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(4)]
        cls.now = datetime.now(timezone.utc).replace(microsecond=0)
        cls.certs = cls.chain()
        cls.synthetic_context = bytes.fromhex('12' * 32)
        cls.synthetic_arot = bytes.fromhex('34' * 32)

    @classmethod
    def chain(cls, issuer_of=None, ca_of=None):
        """Leaf-to-root DER chain; issuer_of/ca_of override one certificate's issuer name or CA flag."""
        names = [x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'node {i}')]) for i in range(4)]
        certs = []
        for i, key in enumerate(cls.keys):
            issuer = (issuer_of or {}).get(i, names[min(i + 1, 3)])
            ca = (ca_of or {}).get(i, i > 0)
            cert = (x509.CertificateBuilder().subject_name(names[i])
                    .issuer_name(issuer).public_key(key.public_key())
                    .serial_number(i + 1).not_valid_before(cls.now - timedelta(days=1))
                    .not_valid_after(cls.now + timedelta(days=1))
                    .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                    .sign(cls.keys[min(i + 1, 3)], hashes.SHA256()))
            certs.append(cert.public_bytes(serialization.Encoding.DER))
        return certs

    def synthetic(self, claims, certs=None, evidence_time=None, lifecycle=0x3001):
        import hashlib
        certs = certs or self.certs
        payload = cbor2.dumps(claims)
        signed = cbor2.dumps(['Signature1', b'\xa1\x01\x26', b'', payload])
        der = self.keys[0].sign(signed, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
        proof = abi_encode(['bytes'] * 6, [*certs, payload, sig])
        return verify_admission_proof(
            proof, expected_context=self.synthetic_context,
            application=bytes.fromhex('56' * 20), category=bytes.fromhex('78' * 32),
            root_fingerprint=hashlib.sha256(certs[3]).digest(),
            firmware_measurement=self.synthetic_arot, lifecycle=lifecycle,
            evidence_time=int(self.now.timestamp()) if evidence_time is None else evidence_time)

    def base_claims(self):
        return {-75008: self.synthetic_context, -75002: 0x3001,
                -75006: [{1: 'ARoT', 2: self.synthetic_arot}]}

    def test_historical_hardware_proof_and_exact_request(self):
        result = check()
        self.assertEqual(result.context.hex(), FIXTURE['expectedContext'][2:])
        self.assertEqual(result.firmware_measurement.hex(), AROT[2:])
        self.assertEqual(result.lifecycle, LIFECYCLE)
        self.assertEqual(len(result.leaf_public), 65)
        self.assertEqual(len(result.member_id), 32)
        self.assertEqual(check(expected_member_id=result.member_id), result)

    def test_independent_policy_and_request_mismatch_rejected(self):
        for field, replacement, message in (
            ('expected_context', '0x' + '11' * 32, 'nonce'),
            ('root_fingerprint', '0x' + '11' * 32, 'root fingerprint'),
            ('firmware_measurement', '0x' + '11' * 32, 'ARoT'),
            ('lifecycle', 0x3002, 'lifecycle'),
            ('session_public', b'\x04' + b'\x00' * 64, 'session key'),
            ('expected_member_id', b'\x11' * 32, 'member ID'),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, message):
                check(**{field: replacement})
        changed = list(REQUEST)
        changed[5] = 1
        with self.assertRaisesRegex(ValueError, 'Request context'):
            check(request_abi=abi_encode(REQUEST_TYPES, changed))

    def test_noncanonical_abi_and_bad_signed_payload_rejected(self):
        proof = bytes.fromhex(FIXTURE['proof'][2:])
        with self.assertRaisesRegex(ValueError, 'noncanonical adapter proof ABI'):
            check(proof=proof + bytes(32))
        parts = list(abi_decode(['bytes'] * 6, proof))
        signature = bytearray(parts[5])
        signature[0] ^= 1
        parts[5] = bytes(signature)
        with self.assertRaisesRegex(ValueError, 'invalid signed EAT payload'):
            check(proof=abi_encode(['bytes'] * 6, parts))

    def test_linked_ca_chain_valid_at_evidence_time_accepted(self):
        result = self.synthetic(self.base_claims())
        self.assertEqual(result.context, self.synthetic_context)
        self.assertEqual(result.firmware_measurement, self.synthetic_arot)

    def test_mutated_chain_rejected(self):
        # Signatures still chain in every case; only names, CA flags, time or lifecycle change.
        unrelated = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'unrelated')])
        day = 86400
        for label, kwargs, message in (
            ('leaf issuer', dict(certs=self.chain(issuer_of={0: unrelated})), 'issuer differs'),
            ('batch issuer', dict(certs=self.chain(issuer_of={1: unrelated})), 'issuer differs'),
            ('batch not CA', dict(certs=self.chain(ca_of={1: False})), 'not a CA'),
            ('root not CA', dict(certs=self.chain(ca_of={3: False})), 'not a CA'),
            ('before validity', dict(evidence_time=int(self.now.timestamp()) - 2 * day), 'not valid at evidence time'),
            ('after validity', dict(evidence_time=int(self.now.timestamp()) + 2 * day), 'not valid at evidence time'),
            ('debug lifecycle pin', dict(lifecycle=0x4001), 'pins missing'),
        ):
            with self.subTest(label), self.assertRaisesRegex(ValueError, message):
                self.synthetic(self.base_claims(), **kwargs)

    def test_committed_v4_admission_passes_and_mutated_chain_fails(self):
        pins = json.loads((ROOT / 'data/run/silabs-measured-pins-v4.json').read_text())['pins']
        evidence = json.loads((ROOT / 'data/run/silabs-measured-admission-v4.json').read_text())['admission']
        from common.silabs_admission import request_valid_until
        def replay(proof, when=None):
            return verify_admission_proof(
                proof, expected_context=evidence['expected_context'], application=pins['application'],
                category=pins['category'], root_fingerprint=pins['root_fingerprint'],
                firmware_measurement=pins['firmware_measurement'], lifecycle=pins['lifecycle'],
                evidence_time=request_valid_until(evidence['request_abi']) if when is None else when,
                request_abi=evidence['request_abi'], session_public=evidence['session_public'],
                expected_member_id=pins['member_id'])
        result = replay(evidence['proof'])
        self.assertEqual(result.lifecycle, 0x3001)
        self.assertEqual(result.member_id.hex(), pins['member_id'][2:])
        parts = list(abi_decode(['bytes'] * 6, bytes.fromhex(evidence['proof'][2:])))
        parts[1], parts[2] = parts[2], parts[1]
        with self.assertRaisesRegex(ValueError, 'certificate chain'):
            replay('0x' + abi_encode(['bytes'] * 6, parts).hex())
        with self.assertRaisesRegex(ValueError, 'not valid at evidence time'):
            replay(evidence['proof'], when=1735689600)  # 2025-01-01, before the leaf's notBefore

    def test_signed_cbor_rejections_match_contract_bounds(self):
        cases = []
        claims = self.base_claims(); claims['unknown'] = 1
        cases.append((claims, 'claim key must be integer'))
        claims = self.base_claims(); claims[1 << 32] = 1
        cases.append((claims, 'unsupported EAT CBOR head'))
        claims = self.base_claims(); claims[-75006] = [{1: 'ARoT', 2: self.synthetic_arot, 'unknown': 1}]
        cases.append((claims, 'claim key must be integer'))
        claims = self.base_claims(); claims[-75002] = 1 << 32
        cases.append((claims, 'unsupported EAT CBOR head'))
        claims = self.base_claims(); claims.update({i: i for i in range(30)})
        cases.append((claims, 'top map exceeds'))
        claims = self.base_claims(); claims[-75006] = [{1: 'ARoT', 2: self.synthetic_arot}] * 9
        cases.append((claims, 'components exceed'))
        claims = self.base_claims(); claims[-75006] = [dict({1: 'ARoT', 2: self.synthetic_arot},
                                                           **{str(i): i for i in range(11)})]
        cases.append((claims, 'component map exceeds'))
        claims = self.base_claims(); claims[99] = list(range(65))
        cases.append((claims, 'container exceeds'))
        claims = self.base_claims(); nested = 1
        for _ in range(10):
            nested = [nested]
        claims[99] = nested
        cases.append((claims, 'nesting exceeds'))
        for claims, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.synthetic(claims)


if __name__ == '__main__':
    unittest.main()
