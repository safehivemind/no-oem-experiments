"""Synthetic Pixel v2 replay only; no phone, deployed cache or member claim."""
import hashlib
import json
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from eth_abi import encode as abi_encode
from eth_utils import keccak

from common.dstack_admission import REQUEST_TYPE, REQUEST_TYPES
from common.pixel_admission import (ATTEST_OID, FAMILY, FRESH_DOMAIN, LINK_DOMAIN,
                                    verify_pixel_admission_proof)


def der(tag, value):
    if len(value) < 128:
        length = bytes((len(value),))
    elif len(value) < 256:
        length = b'\x81' + bytes((len(value),))
    else:
        length = b'\x82' + len(value).to_bytes(2, 'big')
    return tag + length + value


def integer(value, tag=b'\x02'):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), 'big')
    if raw[0] & 128:
        raw = b'\x00' + raw
    return der(tag, raw)


def point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)


def attestation(challenge, boot, signer, *, security=2, locked=True):
    package = der(b'\x30', der(b'\x04', b'com.edgetee.supervisor') + integer(1))
    app = der(b'\x30', der(b'\x31', package) + der(b'\x31', der(b'\x04', signer)))
    soft = der(b'\x30', der(bytes.fromhex('bf8545'), der(b'\x04', app)))
    hw = der(b'\x30', b''.join((
        der(b'\xa1', der(b'\x31', integer(2))),
        der(b'\xa2', integer(3)), der(b'\xa3', integer(256)),
        der(b'\xa5', der(b'\x31', integer(4))), der(b'\xaa', integer(1)),
        der(bytes.fromhex('bf853e'), integer(0)),
        der(bytes.fromhex('bf8377'), der(b'\x05', b'')),
        der(bytes.fromhex('bf8540'), der(b'\x30', der(b'\x04', b'boot-key')
            + der(b'\x01', b'\xff' if locked else b'\x00')
            + integer(1, b'\x0a') + der(b'\x04', boot))),
    )))
    return der(b'\x30', integer(300) + integer(security, b'\x0a') + integer(300)
               + integer(security, b'\x0a') + der(b'\x04', challenge) + der(b'\x04', b'')
               + soft + hw)


def certificate(key, issuer_key, name, issuer_name, serial, now, *, ca=None, att=None):
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
               .public_key(key.public_key()).serial_number(serial)
               .not_valid_before(now - timedelta(days=1))
               .not_valid_after(now + timedelta(days=1)))
    builder = builder.add_extension(x509.BasicConstraints(ca=ca is not None, path_length=ca), critical=True)
    builder = builder.add_extension(x509.KeyUsage(
        digital_signature=ca is None, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=ca is not None,
        crl_sign=ca is not None, encipher_only=False, decipher_only=False), critical=True)
    if att is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(ATTEST_OID, att), critical=False)
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def field(value):
    return len(value).to_bytes(2, 'big') + value


class PixelAdmissionOfflineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now = datetime(2026, 9, 23, 12, tzinfo=timezone.utc)
        cls.app = bytes.fromhex('12' * 20)
        cls.adapter = bytes.fromhex('34' * 20)
        cls.policy = bytes.fromhex('56' * 32)
        cls.boot = bytes.fromhex('78' * 32)
        cls.signer = bytes.fromhex('9a' * 32)
        cls.category = keccak(abi_encode(['uint256', 'bytes32', 'bytes32'], [1, FAMILY, cls.policy]))
        cls.node_key = ec.generate_private_key(ec.SECP256R1())
        cls.image_key = ec.generate_private_key(ec.SECP256R1())
        cls.peer_key = ec.generate_private_key(ec.SECP256R1())
        cls.peer = point(cls.peer_key)
        cls.request = (0, cls.category, '0x' + 'ab' * 20, '0x' + 'cd' * 20,
                       keccak(cls.peer), 0, 1790195342, bytes(32), 1, 0, 0, bytes(32), 0, 0)
        cls.request_abi = abi_encode(REQUEST_TYPES, cls.request)
        cls.context = keccak(abi_encode(['string', 'uint256', 'address', REQUEST_TYPE],
                                       ['NO_OEM_APPLICATION_V1', 11155111,
                                        '0x' + cls.app.hex(), cls.request]))
        cls.root_key = ec.generate_private_key(ec.SECP384R1())
        cls.tier2_key = ec.generate_private_key(ec.SECP384R1())
        cls.tier1_key = ec.generate_private_key(ec.SECP256R1())
        cls.root = certificate(cls.root_key, cls.root_key, 'root', 'root', 1, cls.now, ca=2)
        cls.tier2 = certificate(cls.tier2_key, cls.root_key, 'tier2', 'root', 2, cls.now, ca=1)
        cls.tier1 = certificate(cls.tier1_key, cls.tier2_key, 'tier1', 'tier2', 3, cls.now, ca=0)
        cls.node = certificate(cls.node_key, cls.tier1_key, 'node', 'tier1', 4, cls.now,
                               att=attestation(cls.boot.hex().encode() + b'/1/yellow', cls.boot, cls.signer))
        fresh = keccak(FRESH_DOMAIN + (11155111).to_bytes(32, 'big') + cls.app + cls.adapter
                       + cls.context + cls.peer)
        cls.image = certificate(cls.image_key, cls.tier1_key, 'image', 'tier1', 5, cls.now,
                                att=attestation(fresh, cls.boot, cls.signer))
        cls.snapshot = b'{}'
        cls.pins = dict(expected_context=cls.context, application=cls.app, adapter=cls.adapter,
                        policy_digest=cls.policy, boot_hash=cls.boot,
                        signing_cert_digest=cls.signer, old_root_hash=keccak(cls.root),
                        new_root_hash=bytes(32),
                        cache_records={keccak(cls.tier1): (keccak(cls.tier2), keccak(cls.root))},
                        revocation_snapshot=cls.snapshot,
                        revocation_snapshot_sha256=hashlib.sha256(cls.snapshot).digest(),
                        observed_at=cls.now)

    def proof(self, *, request=None, peer=None, node=None, image=None, root=None,
              node_signature=None, image_signature=None, peer_signature=None):
        request = self.request_abi if request is None else request
        peer = self.peer if peer is None else peer
        node = self.node if node is None else node
        image = self.image if image is None else image
        root = self.root if root is None else root
        link = (LINK_DOMAIN + (11155111).to_bytes(32, 'big') + self.app + self.adapter
                + self.context + point(self.node_key) + point(self.image_key) + peer + self.boot)
        signatures = [node_signature or self.node_key.sign(link, ec.ECDSA(hashes.SHA256())),
                      image_signature or self.image_key.sign(link, ec.ECDSA(hashes.SHA256())),
                      peer_signature or self.peer_key.sign(link, ec.ECDSA(hashes.SHA256()))]
        chain_node = [node, self.tier1, self.tier2, root]
        chain_image = [image, self.tier1, self.tier2, root]
        return (b'\x02' + field(request) + field(peer)
                + bytes((4,)) + b''.join(field(cert) for cert in chain_node)
                + bytes((4,)) + b''.join(field(cert) for cert in chain_image)
                + b''.join(field(sig) for sig in signatures))

    def check(self, proof=None, **pins):
        arguments = dict(self.pins)
        arguments.update(pins)
        return verify_pixel_admission_proof(self.proof() if proof is None else proof, **arguments)

    def test_synthetic_full_v2_replay(self):
        result = self.check()
        self.assertEqual(result.context, self.context)
        self.assertEqual(result.request_abi, self.request_abi)
        self.assertEqual(result.node_public, point(self.node_key))
        self.assertEqual(result.process_peer_public, self.peer)
        self.assertEqual(self.check(expected_member_id=result.member_id), result)

    def test_official_status_entries_use_hex_serials(self):
        def check_status(serial):
            snapshot = json.dumps({'entries': {serial: {'status': 'REVOKED'}}}).encode()
            return self.check(revocation_snapshot=snapshot,
                              revocation_snapshot_sha256=hashlib.sha256(snapshot).digest())
        self.assertEqual(check_status('10').context, self.context)
        with self.assertRaisesRegex(ValueError, 'certificate chain or attestation'):
            check_status('04')

    def test_cached_new_root_can_expire_after_registration(self):
        expired_root = certificate(self.root_key, self.root_key, 'root', 'root', 1,
                                   self.now - timedelta(days=2), ca=2)
        self.check(self.proof(root=expired_root), old_root_hash=keccak(self.root),
                   new_root_hash=keccak(expired_root),
                   cache_records={keccak(self.tier1): (keccak(self.tier2), keccak(expired_root))})

    def test_wrong_version_shape_and_exact_request(self):
        proof = self.proof()
        for changed in (b'\x01' + proof[1:], proof + b'\x00', proof[:-1],
                        b'\x02' + b'\x00\x00' + proof[3:]):
            with self.subTest(changed=len(changed)), self.assertRaises(ValueError):
                self.check(changed)
        request = list(self.request); request[4] = bytes.fromhex('11' * 32)
        with self.assertRaisesRegex(ValueError, 'peer hash'):
            self.check(self.proof(request=abi_encode(REQUEST_TYPES, request)))
        with self.assertRaisesRegex(ValueError, 'context'):
            self.check(expected_context=bytes.fromhex('22' * 32))
        with self.assertRaisesRegex(ValueError, 'selected Request'):
            self.check(expected_request_abi=bytes(448))

    def test_three_signatures_and_policy_mutations(self):
        for position in range(3):
            signatures = [None, None, None]
            signatures[position] = self.peer_key.sign(b'wrong link', ec.ECDSA(hashes.SHA256()))
            with self.subTest(position=position), self.assertRaisesRegex(ValueError, 'link signature'):
                self.check(self.proof(node_signature=signatures[0],
                                      image_signature=signatures[1], peer_signature=signatures[2]))
        for pin in ('boot_hash', 'signing_cert_digest', 'adapter', 'policy_digest'):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                self.check(**{pin: bytes.fromhex('ee' * (20 if pin == 'adapter' else 32))})
        with self.assertRaisesRegex(ValueError, 'snapshot bytes'):
            self.check(revocation_snapshot=b'{"4":{"status":"REVOKED"}}')
        snapshot = b'{"4":{"status":"REVOKED"}}'
        with self.assertRaisesRegex(ValueError, 'certificate chain'):
            self.check(revocation_snapshot=snapshot,
                       revocation_snapshot_sha256=hashlib.sha256(snapshot).digest())
        with self.assertRaisesRegex(ValueError, 'certificate chain'):
            self.check(cache_records={keccak(self.tier1): (bytes(32), keccak(self.root))})

    def test_mutated_signed_attestations_and_selected_time(self):
        wrong_node = certificate(self.node_key, self.tier1_key, 'node', 'tier1', 4, self.now,
                                 att=attestation(b'wrong node challenge', self.boot, self.signer))
        with self.assertRaisesRegex(ValueError, 'boot, package or signer'):
            self.check(self.proof(node=wrong_node))
        wrong_image = certificate(self.image_key, self.tier1_key, 'image', 'tier1', 5, self.now,
                                  att=attestation(b'wrong image challenge', self.boot, self.signer))
        with self.assertRaisesRegex(ValueError, 'fresh image challenge'):
            self.check(self.proof(image=wrong_image))
        tampered_node = bytearray(self.node); tampered_node[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'certificate chain'):
            self.check(self.proof(node=bytes(tampered_node)))
        with self.assertRaisesRegex(ValueError, 'certificate chain'):
            self.check(old_root_hash=bytes.fromhex('11' * 32), new_root_hash=keccak(self.root),
                       observed_at=self.now + timedelta(days=2))
        with self.assertRaisesRegex(ValueError, 'certificate chain'):
            self.check(onchain_revoked_serials=(b'\x04',))
        weak_node = certificate(self.node_key, self.tier1_key, 'node', 'tier1', 4, self.now,
                                att=attestation(self.boot.hex().encode() + b'/1/yellow',
                                                self.boot, self.signer, security=1))
        with self.assertRaisesRegex(ValueError, 'certificate chain'):
            self.check(self.proof(node=weak_node))
        unlocked_image = certificate(self.image_key, self.tier1_key, 'image', 'tier1', 5, self.now,
                                     att=attestation(keccak(FRESH_DOMAIN
                                                         + (11155111).to_bytes(32, 'big')
                                                         + self.app + self.adapter + self.context
                                                         + self.peer), self.boot, self.signer,
                                                     locked=False))
        with self.assertRaisesRegex(ValueError, 'boot, package or signer'):
            self.check(self.proof(image=unlocked_image))


if __name__ == '__main__':
    unittest.main()
