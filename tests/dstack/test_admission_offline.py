"""Synthetic mirror of DstackAdmissionV1.t.sol key/signature fixture."""
import unittest

from eth_abi import encode as abi_encode
from eth_keys import keys
from eth_utils import keccak

from common.dstack_admission import (
    HALF_ORDER, PROOF_TYPE, REQUEST_TYPE, SECP256K1_ORDER,
    verify_admission_response,
)


APP = bytes.fromhex("44" * 20)
CATEGORY = bytes.fromhex("55" * 32)
OWNER = bytes.fromhex("66" * 20)
APP_ID = bytes.fromhex("1234567890123456789012345678901234567890")
DERIVED_KEY = keys.PrivateKey((1).to_bytes(32, "big"))
APP_KEY = keys.PrivateKey((2).to_bytes(32, "big"))
KMS_KEY = keys.PrivateKey((3).to_bytes(32, "big"))
DERIVED = DERIVED_KEY.public_key.to_compressed_bytes()
APP_PUBLIC = APP_KEY.public_key.to_compressed_bytes()
KMS_ROOT = KMS_KEY.public_key.to_canonical_address()


def sign(key, digest, *, v27=True):
    signature = bytes(key.sign_msg_hash(digest))
    return signature[:64] + bytes((signature[64] + (27 if v27 else 0),))


def fixture():
    request = dict(action=1, category="0x" + CATEGORY.hex(), owner="0x" + OWNER.hex(),
                   member_signer="0x" + DERIVED_KEY.public_key.to_canonical_address().hex(),
                   session_key_hash="0x" + keccak(DERIVED).hex(), nonce=7,
                   valid_until=1800000000, scope="0x" + "00" * 32, epoch=1,
                   key_x=0, key_y=0, envelope_digest="0x" + "00" * 32,
                   app_key_x=0, app_key_y=0)
    raw = (1, CATEGORY, "0x" + OWNER.hex(), request["member_signer"], keccak(DERIVED),
           7, 1800000000, bytes(32), 1, 0, 0, bytes(32), 0, 0)
    context = keccak(abi_encode(["string", "uint256", "address", REQUEST_TYPE],
                                ["NO_OEM_APPLICATION_V1", 11155111, "0x" + APP.hex(), raw]))
    app_sig = sign(APP_KEY, keccak(b"ethereum:" + DERIVED.hex().encode("ascii")))
    kms_sig = sign(KMS_KEY, keccak(b"dstack-kms-issued:" + APP_ID + APP_PUBLIC))
    context_digest = keccak(b"\x19Ethereum Signed Message:\n32" + context)
    context_sig = sign(DERIVED_KEY, context_digest)
    proof = abi_encode([PROOF_TYPE], [(DERIVED, APP_PUBLIC, app_sig, kms_sig, context_sig)])
    response = {"context": "0x" + context.hex(), "proof": "0x" + proof.hex(),
                "member_signature": "0x" + context_sig.hex(),
                "subject": "0x" + keccak(DERIVED).hex()}
    return request, response


def verify(request, response, **overrides):
    pins = dict(application=APP, category=CATEGORY, owner=OWNER,
                expected_app_id=APP_ID, expected_kms_root=KMS_ROOT)
    pins.update(overrides)
    return verify_admission_response(request, response, **pins)


class DstackAdmissionOfflineTests(unittest.TestCase):
    def test_synthetic_solidity_fixture_semantics(self):
        request, response = fixture()
        result = verify(request, response)
        self.assertEqual(result.derived_public, DERIVED)
        self.assertEqual(result.app_public, APP_PUBLIC)
        self.assertEqual(result.subject, keccak(DERIVED))
        self.assertEqual(result.member_signer, DERIVED_KEY.public_key.to_canonical_address())
        self.assertEqual(result.member_id, keccak(abi_encode(["bytes32", "bytes32"],
                                                         [CATEGORY, keccak(DERIVED)])))
        self.assertEqual(verify(request, response, expected_member_id=result.member_id), result)

    def test_changed_context_request_and_selection_fail(self):
        request, response = fixture()
        changed = dict(request, nonce=8)
        with self.assertRaisesRegex(ValueError, "context differs"):
            verify(changed, response)
        with self.assertRaisesRegex(ValueError, "category/owner"):
            verify(request, response, category=bytes.fromhex("77" * 32))
        with self.assertRaisesRegex(ValueError, "selected run"):
            verify(request, response, expected_member_id=bytes(32))

    def test_wrong_app_id_root_and_session_bindings_fail(self):
        request, response = fixture()
        with self.assertRaisesRegex(ValueError, "KMS signature"):
            verify(request, response, expected_app_id=bytes.fromhex("99" * 20))
        with self.assertRaisesRegex(ValueError, "KMS signature"):
            verify(request, response, expected_kms_root=bytes.fromhex("99" * 20))
        altered = dict(request, session_key_hash="0x" + "aa" * 32)
        altered_context = keccak(abi_encode(["string", "uint256", "address", REQUEST_TYPE],
                                         ["NO_OEM_APPLICATION_V1", 11155111, "0x" + APP.hex(),
                                          (1, CATEGORY, "0x" + OWNER.hex(), request["member_signer"],
                                           bytes.fromhex("aa" * 32), 7, 1800000000,
                                           bytes(32), 1, 0, 0, bytes(32), 0, 0)]))
        changed = dict(response, context="0x" + altered_context.hex())
        with self.assertRaisesRegex(ValueError, "context signature"):
            verify(altered, changed)

    def test_invalid_point_high_s_and_noncanonical_abi_fail(self):
        request, response = fixture()
        from eth_abi import decode as abi_decode
        proof = list(abi_decode([PROOF_TYPE], bytes.fromhex(response["proof"][2:]))[0])
        proof[0] = bytes.fromhex("02" + "ff" * 32)
        bad = dict(response, proof="0x" + abi_encode([PROOF_TYPE], [tuple(proof)]).hex())
        with self.assertRaisesRegex(ValueError, "invalid secp256k1 point"):
            verify(request, bad)
        proof[0] = DERIVED
        sig = bytearray(proof[4])
        low_s = int.from_bytes(sig[32:64], "big")
        self.assertLessEqual(low_s, HALF_ORDER)
        sig[32:64] = (SECP256K1_ORDER - low_s).to_bytes(32, "big")
        proof[4] = bytes(sig)
        bad["proof"] = "0x" + abi_encode([PROOF_TYPE], [tuple(proof)]).hex()
        with self.assertRaisesRegex(ValueError, "low-S"):
            verify(request, bad)
        bad = dict(response, proof=response["proof"] + "00" * 32)
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            verify(request, bad)

    def test_external_member_signature_and_scope_response(self):
        request, response = fixture()
        scope_response = dict(response)
        del scope_response["subject"]
        self.assertEqual(verify(request, scope_response).subject, keccak(DERIVED))
        # Contract ECDSA for memberSignature does not admit the adapter's 0/1 v.
        raw = bytes.fromhex(response["member_signature"][2:])
        wrong = dict(response, member_signature="0x" + (raw[:64] + bytes((raw[64] - 27,))).hex())
        with self.assertRaisesRegex(ValueError, "v=27/28"):
            verify(request, wrong)

    def test_adapter_accepts_zero_one_recovery_ids_and_rejects_wrong_app_signature(self):
        from eth_abi import decode as abi_decode
        request, response = fixture()
        proof = list(abi_decode([PROOF_TYPE], bytes.fromhex(response["proof"][2:]))[0])
        proof[2:5] = [sig[:64] + bytes((sig[64] - 27,)) for sig in proof[2:5]]
        normalized = dict(response, proof="0x" + abi_encode([PROOF_TYPE], [tuple(proof)]).hex())
        self.assertEqual(verify(request, normalized).subject, keccak(DERIVED))
        proof[2] = bytes.fromhex(response["member_signature"][2:])
        wrong = dict(response, proof="0x" + abi_encode([PROOF_TYPE], [tuple(proof)]).hex())
        with self.assertRaisesRegex(ValueError, "app signature"):
            verify(request, wrong)


if __name__ == "__main__":
    unittest.main()
