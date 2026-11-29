"""Strict offline replay of MembershipReceiptV1's frozen tokenURI template.

The caller authenticates the tokenURI and categoryOf reads at the selected
claim block. This parser establishes metadata bytes, never wallet or explorer
display: those require separate first-hand observations.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import json


JSON_PREFIX = "data:application/json;utf8,"
IMAGE_PREFIX = "data:image/svg+xml;base64,"
NAME = "No-OEM membership receipt"
DESCRIPTION = "Admission receipt; not physical-device uniqueness or current eligibility"
SVG = (b'<svg xmlns="http://www.w3.org/2000/svg" width="320" height="320">'
       b'<rect width="320" height="320" fill="#14213d"/>'
       b'<text x="160" y="160" fill="white" font-size="32" '
       b'text-anchor="middle">No-OEM</text></svg>')
IMAGE = IMAGE_PREFIX + base64.b64encode(SVG).decode("ascii")
MAX_URI_BYTES = 4096
MAX_JSON_BYTES = 2048
MAX_SVG_BYTES = 1024


@dataclass(frozen=True)
class ReceiptMetadata:
    member_id: bytes
    category_id: bytes
    name: str
    description: str
    image_svg: bytes


def expected_receipt_token_uri(member_id: bytes, category_id: bytes) -> str:
    """Construct the exact Solidity template for an already authenticated ID."""
    if not isinstance(member_id, bytes) or len(member_id) != 32:
        raise ValueError("member ID must be bytes32")
    if not isinstance(category_id, bytes) or len(category_id) != 32:
        raise ValueError("category ID must be bytes32")
    fields = {"name": NAME, "description": DESCRIPTION, "image": IMAGE,
              "member": "0x" + member_id.hex(), "category": "0x" + category_id.hex()}
    return JSON_PREFIX + json.dumps(fields, separators=(",", ":"), ensure_ascii=True)


def verify_receipt_token_uri(token_uri: str, *, expected_member_id: bytes,
                             expected_category_id: bytes) -> ReceiptMetadata:
    """Reject any metadata bytes outside the frozen, self-contained contract URI."""
    expected = expected_receipt_token_uri(expected_member_id, expected_category_id)
    if not isinstance(token_uri, str) or len(token_uri) > MAX_URI_BYTES:
        raise ValueError("tokenURI absent or oversized")
    try:
        uri_bytes = token_uri.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("tokenURI must be ASCII") from exc
    if len(uri_bytes) > MAX_URI_BYTES or not token_uri.startswith(JSON_PREFIX):
        raise ValueError("tokenURI is not the exact JSON data URI")
    json_bytes = uri_bytes[len(JSON_PREFIX):]
    if len(json_bytes) > MAX_JSON_BYTES:
        raise ValueError("tokenURI JSON oversized")

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate tokenURI JSON field")
            value[key] = item
        return value

    try:
        fields = json.loads(json_bytes, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("malformed tokenURI JSON") from exc
    if not isinstance(fields, dict) or set(fields) != {"name", "description", "image", "member", "category"}:
        raise ValueError("tokenURI fields differ from receipt contract")
    if (fields["name"] != NAME or fields["description"] != DESCRIPTION
            or fields["member"] != "0x" + expected_member_id.hex()
            or fields["category"] != "0x" + expected_category_id.hex()):
        raise ValueError("tokenURI name, description, member or category differs")
    image = fields["image"]
    if not isinstance(image, str) or not image.startswith(IMAGE_PREFIX) or len(image) > 2048:
        raise ValueError("receipt image must be bounded inline SVG data")
    encoded = image[len(IMAGE_PREFIX):]
    try:
        svg = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("receipt SVG base64 invalid") from exc
    if len(svg) > MAX_SVG_BYTES or svg != SVG or base64.b64encode(svg).decode("ascii") != encoded:
        raise ValueError("receipt SVG differs from inert contract image")
    if token_uri != expected:
        raise ValueError("tokenURI serialization differs from receipt contract")
    return ReceiptMetadata(expected_member_id, expected_category_id, NAME, DESCRIPTION, svg)
