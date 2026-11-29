#!/usr/bin/env python3
"""Verify one recorded dstack TDX quote and its quote-bound launch measurements offline.

Requires the MIT-licensed ``dcap-qvl==0.3.13`` Python binding and captured Intel
collateral. Verification is historical at the explicit ``--verified-at`` time;
it does not establish later revocation status or a successful application run.
The boot baseline must be calculated separately from approved OS image bytes;
this tool compares it with the verified quote, but does not calculate it.
The caller supplies independent expected identifiers; none is learned from the
capture itself. The compose text is not an input: the check shows that the quote
and RTMR3 replay carry the expected compose hash, not which compose text (image,
pre-launch script) produced it. The anonymous-review records omit that text.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


class QuoteCheckError(ValueError):
    pass


def require(condition: bool, label: str) -> None:
    if not condition:
        raise QuoteCheckError(label)


def load_json(path: Path) -> dict:
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 1_000_000,
            f"unsafe or missing JSON: {path}")

    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"duplicate JSON field: {key}")
            result[key] = value
        return result

    try:
        result = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
    except (OSError, UnicodeError, ValueError) as exc:
        raise QuoteCheckError(f"invalid JSON: {path}") from exc
    require(isinstance(result, dict), f"JSON root is not an object: {path}")
    return result


def hex_bytes(value: str, size: int | None, label: str) -> bytes:
    require(isinstance(value, str) and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", value) is not None,
            f"invalid {label} hex")
    raw = value.removeprefix("0x")
    require(len(raw) % 2 == 0, f"odd {label} hex")
    decoded = bytes.fromhex(raw)
    require(size is None or len(decoded) == size, f"wrong {label} size")
    return decoded


def verified_device_id(verified, expected: str | None = None) -> str:
    """Derive the KMS device identifier from DCAP-verified PCK PPID bytes."""
    ppid = bytes(verified.ppid)
    require(len(ppid) == 16, "verified PCK PPID has wrong size")
    device_id = hashlib.sha256(ppid).digest()
    if expected is not None:
        require(device_id == hex_bytes(expected, 32, "expected device ID"),
                "verified PCK device ID differs from independent pin")
    return "0x" + device_id.hex()


def verify_measurements(attestation: dict, verified_td: dict, *, app_id: str,
                        compose_hash: str, os_image_hash: str,
                        expected_boot_mrs: dict) -> dict:
    """Bind the cloud event log to independently verified quote fields."""
    app = hex_bytes(app_id, 20, "expected app ID")
    expected_compose = hex_bytes(compose_hash, 32, "expected compose hash")
    expected_os = hex_bytes(os_image_hash, 32, "expected OS image hash")
    require(isinstance(expected_boot_mrs, dict), "independent boot baseline required")
    for name, report_name in (("mrtd", "mr_td"), ("rtmr0", "rt_mr0"),
                              ("rtmr1", "rt_mr1"), ("rtmr2", "rt_mr2")):
        expected_mr = hex_bytes(expected_boot_mrs.get(name), 48, f"expected {name}")
        quoted_mr = hex_bytes(verified_td.get(report_name), 48, f"verified {name}")
        require(expected_mr == quoted_mr, f"approved OS boot {name} differs from quote")
    require(isinstance(attestation, dict) and isinstance(verified_td, dict),
            "missing attestation or verified TDX report")
    tcb = attestation.get("tcb_info")
    require(isinstance(tcb, dict), "missing TDX event log")
    events = tcb.get("event_log")
    require(isinstance(events, list) and 1 <= len(events) <= 1024, "invalid TDX event log")
    config_id = hex_bytes(verified_td.get("mr_config_id"), 48, "verified MRCONFIGID")
    require(config_id == b"\x01" + expected_compose + b"\x00" * 15,
            "quote MRCONFIGID differs from independently expected compose")

    selected: dict[str, bytes] = {}
    registers: dict[int, bytes] = {}
    counts = {index: 0 for index in range(4)}
    for index in range(4):
        state = b"\x00" * 48
        for entry in events:
            require(isinstance(entry, dict) and type(entry.get("imr")) is int,
                    "malformed TDX event")
            if entry["imr"] != index:
                continue
            counts[index] += 1
            digest = hex_bytes(entry.get("digest"), 48, "event digest")
            if index == 3:
                name, kind = entry.get("event"), entry.get("event_type")
                require(isinstance(name, str) and type(kind) is int and 0 <= kind < 2**32,
                        "malformed RTMR3 event")
                payload = hex_bytes(entry.get("event_payload"), None, "RTMR3 payload") \
                    if entry.get("event_payload") else b""
                computed = hashlib.sha384(kind.to_bytes(4, "little") + b":" +
                                           name.encode("utf-8") + b":" + payload).digest()
                require(computed == digest, f"RTMR3 event digest differs: {name}")
                if name in ("app-id", "compose-hash", "os-image-hash"):
                    require(name not in selected, f"duplicate RTMR3 event: {name}")
                    selected[name] = payload
            state = hashlib.sha384(state + digest).digest()
        require(counts[index] > 0, f"no events for RTMR{index}")
        require(state == hex_bytes(verified_td.get(f"rt_mr{index}"), 48,
                                   f"verified RTMR{index}"), f"RTMR{index} replay differs")
        registers[index] = state
    require(selected == {"app-id": app, "compose-hash": expected_compose,
                         "os-image-hash": expected_os},
            "quote-bound app, compose or OS event differs from expected policy")
    attributes = hex_bytes(verified_td.get("td_attributes"), 8, "TD attributes")
    require(int.from_bytes(attributes, "little") & 1 == 0, "TDX debug mode enabled")
    return {
        "app_id": "0x" + app.hex(),
        "compose_hash": "0x" + expected_compose.hex(),
        "os_image_hash": "0x" + expected_os.hex(),
        "rtmr_replay": {str(index): value.hex() for index, value in registers.items()},
        "event_counts": {str(index): count for index, count in counts.items()},
        "boot_mrs": {name: expected_boot_mrs[name] for name in
                     ("mrtd", "rtmr0", "rtmr1", "rtmr2")},
    }


def verify_capture(attestation_path: Path, collateral_path: Path, *, verified_at: int,
                   app_id: str, compose_hash: str, os_image_hash: str,
                   boot_baseline_path: Path, device_id: str | None = None) -> dict:
    require(type(verified_at) is int and verified_at > 0,
            "positive historical verification time required")
    attestation, collateral = load_json(attestation_path), load_json(collateral_path)
    baseline = load_json(boot_baseline_path)
    expected_boot_mrs = baseline.get("expected_boot_mrs")
    require(isinstance(expected_boot_mrs, dict), "independent boot baseline required")
    certs = attestation.get("app_certificates")
    require(isinstance(certs, list) and certs and isinstance(certs[0], dict),
            "missing quote certificate")
    quote = hex_bytes(certs[0].get("quote"), None, "TDX quote")
    require(len(quote) > 1000, "TDX quote too short")
    try:
        import dcap_qvl
    except ImportError as exc:
        raise QuoteCheckError("install pinned dcap-qvl==0.3.13") from exc
    require(getattr(dcap_qvl, "__version__", None) == "0.3.13",
            "dcap-qvl version differs from tested 0.3.13")
    try:
        parsed = dcap_qvl.QuoteCollateralV3.from_json(json.dumps(collateral))
        verified = dcap_qvl.verify(quote, parsed, verified_at)
        report = json.loads(verified.to_json())
    except Exception as exc:
        raise QuoteCheckError("Intel DCAP quote verification failed") from exc
    require(report.get("status") == "UpToDate" and report.get("advisory_ids") == [],
            "Intel TCB status or advisory policy rejected")
    quoted_device_id = verified_device_id(verified, device_id)
    td = report.get("report", {}).get("TD10")
    require(isinstance(td, dict), "expected TDX TD10 quote report")
    checks = verify_measurements(attestation, td, app_id=app_id,
                                 compose_hash=compose_hash, os_image_hash=os_image_hash,
                                 expected_boot_mrs=expected_boot_mrs)
    return {"status": "PASS", "scope": "historical Intel quote/TCB, independently supplied OS boot measurements, event-log replay and quote-bound compose hash; compose text -> compose hash not re-run (text withheld)",
            "verified_at_unix": verified_at, "tcb_status": report["status"],
            "advisory_ids": report["advisory_ids"],
            "quote_sha256": hashlib.sha256(quote).hexdigest(),
            "device_id": quoted_device_id,
            "collateral_sha256": hashlib.sha256(collateral_path.read_bytes()).hexdigest(),
            "boot_baseline_sha256": hashlib.sha256(boot_baseline_path.read_bytes()).hexdigest(),
            **checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--collateral", type=Path, required=True)
    parser.add_argument("--verified-at", type=int, required=True,
                        help="Unix time selected for historical collateral verification")
    parser.add_argument("--expect-app-id", required=True)
    parser.add_argument("--expect-compose-hash", required=True)
    parser.add_argument("--expect-os-image-hash", required=True)
    parser.add_argument("--expect-device-id",
                        help="Independent SHA256(PCK PPID) device pin")
    parser.add_argument("--boot-baseline", type=Path, required=True,
                        help="JSON with expected_boot_mrs independently computed from the approved OS image")
    args = parser.parse_args()
    try:
        result = verify_capture(args.attestation, args.collateral,
                                verified_at=args.verified_at,
                                app_id=args.expect_app_id,
                                compose_hash=args.expect_compose_hash,
                                os_image_hash=args.expect_os_image_hash,
                                device_id=args.expect_device_id,
                                boot_baseline_path=args.boot_baseline)
    except QuoteCheckError as exc:
        print(json.dumps({"status": "FAIL", "check": "dstack_quote", "error": str(exc)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
