"""Frozen receipt metadata is distinct from a wallet/explorer display capture."""
import base64
import json
from pathlib import Path
import re
import unittest

from common.nft_metadata import ReceiptMetadata, verify_receipt_token_uri


SOURCE = Path(__file__).resolve().parents[1] / "contracts/application/DemoAssetsV1.sol"
PREFIX = "data:application/json;utf8,"
IMAGE_PREFIX = "data:image/svg+xml;base64,"
MEMBER = bytes.fromhex("12" * 32)
CATEGORY = bytes.fromhex("34" * 32)


class ReceiptMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        contract = SOURCE.read_text()
        cls.image64 = re.search(r"data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)", contract).group(1)
        cls.svg = base64.b64decode(cls.image64, validate=True)
        cls.fields = {
            "name": "No-OEM membership receipt",
            "description": "Admission receipt; not physical-device uniqueness or current eligibility",
            "image": IMAGE_PREFIX + cls.image64,
            "member": "0x" + MEMBER.hex(),
            "category": "0x" + CATEGORY.hex(),
        }

    def uri(self, fields=None):
        return PREFIX + json.dumps(self.fields if fields is None else fields,
                                   separators=(",", ":"))

    def check(self, uri=None):
        return verify_receipt_token_uri(self.uri() if uri is None else uri,
                                        expected_member_id=MEMBER,
                                        expected_category_id=CATEGORY)

    def test_exact_contract_metadata_and_inert_inline_image(self):
        result = self.check()
        self.assertIsInstance(result, ReceiptMetadata)
        self.assertEqual((result.member_id, result.category_id, result.image_svg),
                         (MEMBER, CATEGORY, self.svg))
        self.assertEqual(self.svg, b'<svg xmlns="http://www.w3.org/2000/svg" '
                         b'width="320" height="320"><rect width="320" height="320" '
                         b'fill="#14213d"/><text x="160" y="160" fill="white" '
                         b'font-size="32" text-anchor="middle">No-OEM</text></svg>')

    def test_member_category_and_required_fields_are_exact(self):
        for key, value in (("member", "0x" + "56" * 32),
                           ("category", "0x" + "78" * 32),
                           ("name", "Other"), ("description", "Current eligibility")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(self.uri(dict(self.fields, **{key: value})))
        for fields in (dict(self.fields, extra=True),
                       {key: value for key, value in self.fields.items() if key != "image"}):
            with self.assertRaises(ValueError):
                self.check(self.uri(fields))
        with self.assertRaises(ValueError):
            verify_receipt_token_uri(self.uri(), expected_member_id=bytes(31),
                                     expected_category_id=CATEGORY)

    def test_malformed_noncanonical_and_oversized_json_are_rejected(self):
        variants = (
            "https://example.invalid/metadata.json",
            PREFIX + "{",
            PREFIX + '{"name":"x","name":"y"}',
            self.uri() + " ",
            self.uri(dict(reversed(list(self.fields.items())))),
            self.uri().replace("No-OEM", "Nö-OEM", 1),
            PREFIX + "{" + '"description":"' + "a" * 3000 + '"}',
            PREFIX + "a" * 5000,
        )
        for value in variants:
            with self.subTest(value=value[:40]), self.assertRaises(ValueError):
                self.check(value)

    def test_active_external_or_invalid_svg_cannot_replace_contract_image(self):
        for image in (
            "https://example.invalid/image.svg",
            IMAGE_PREFIX + "!",
            IMAGE_PREFIX + base64.b64encode(b'<svg><script>alert(1)</script></svg>').decode(),
            IMAGE_PREFIX + base64.b64encode(b'<svg><image href="https://example.invalid/x"/></svg>').decode(),
            IMAGE_PREFIX + base64.b64encode(b"<svg>" + b"x" * 1200 + b"</svg>").decode(),
        ):
            with self.subTest(image=image[:40]), self.assertRaises(ValueError):
                self.check(self.uri(dict(self.fields, image=image)))


if __name__ == "__main__":
    unittest.main()
