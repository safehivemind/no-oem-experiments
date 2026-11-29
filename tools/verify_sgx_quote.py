#!/usr/bin/env python3
"""Decode and verify one recorded SGX DCAP quote offline against captured Intel collateral.

Uses the MIT-licensed ``dcap-qvl==0.3.13`` binding pinned in requirements-verify.txt.
Verification is historical at the explicit ``--verified-at`` time.
"""
import argparse
import json
from pathlib import Path

import dcap_qvl


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--quote", type=Path, default=Path("data/sgx/gramine-rsademo-2024/quote.hex"))
    p.add_argument("--collateral", type=Path, default=Path("data/sgx/gramine-rsademo-2024/intel-collateral.json"))
    p.add_argument("--verified-at", type=int, required=True)
    a = p.parse_args()
    raw = bytes.fromhex(a.quote.read_text().strip())
    q = dcap_qvl.parse_quote(raw)
    assert q.is_sgx() and q.header.version == 3, "expected an SGX v3 quote"
    r = q.report
    verified = dcap_qvl.verify(raw, dcap_qvl.QuoteCollateralV3.from_json(a.collateral.read_text()), a.verified_at)
    print(json.dumps({
        "quote_version": q.header.version, "attestation_key_type": q.header.attestation_key_type,
        "fmspc": q.fmspc(), "mr_enclave": r.mr_enclave.hex(), "mr_signer": r.mr_signer.hex(),
        "report_data": r.report_data.hex(), "verified_at_unix": a.verified_at,
        "tcb_status": verified.status, "advisory_ids": verified.advisory_ids,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
