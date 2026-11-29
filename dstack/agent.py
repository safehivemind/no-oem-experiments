#!/usr/bin/env python3
"""Structured CVM API. No fixed proof or arbitrary hash/secret-signing endpoint."""
from __future__ import annotations

from flask import Flask, jsonify, request

from dstack.participant import ChainPolicy, Denied, DstackIdentity, MemoryScopeStore, Participant, ScopeStore


def _hex(value, size=None):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise Denied("expected 0x-prefixed hex")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as exc:
        raise Denied("invalid hex") from exc
    if size is not None and len(raw) != size:
        raise Denied(f"expected {size} bytes")
    return raw


REQUEST_BYTES = {"category":32, "owner":20, "member_signer":20,
                 "session_key_hash":32, "scope":32, "envelope_digest":32,
                 "challenge":None}

HEX_OUTPUTS = {"app_id", "member", "subject", "derived_public", "kms_root",
               "context", "proof", "member_signature", "session_id", "challenge",
               "ephemeral", "transcript_hash", "signature", "scope", "custody_public",
               "application_public", "envelope", "envelope_digest", "digest", "raw", "custody_signature",
               "application_signature", "possession_raw", "acceptance_signature", "parcel_signature"}


def _wire(value):
    """Use a single 0x-prefixed byte encoding at the HTTP boundary."""
    if isinstance(value, dict):
        return {key: ("0x" + item if key in HEX_OUTPUTS and isinstance(item, str)
                      and not item.startswith("0x") else _wire(item))
                for key, item in value.items()}
    if isinstance(value, list):
        return [_wire(item) for item in value]
    return value


def _request(body):
    if not isinstance(body, dict) or not isinstance(body.get("request"), dict):
        raise Denied("structured request required")
    item = dict(body["request"])
    for name,size in REQUEST_BYTES.items():
        if name in item:
            item[name] = _hex(item[name], size)
    return item


def create_app(identity: DstackIdentity, chain_policy: ChainPolicy,
               store: ScopeStore | None = None) -> Flask:
    if identity is None or chain_policy is None:
        raise Denied("KMS identity and chain policy are required")
    participant = Participant(identity, chain_policy, store if store is not None else MemoryScopeStore())
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 32768

    @app.errorhandler(Denied)
    @app.errorhandler(ValueError)
    def denied(exc):
        return jsonify({"error": str(exc)}), 403

    @app.get("/info")
    def info():
        return jsonify(_wire({"app_id": identity.app_id.hex(), "member": participant.member_id.hex(),
                        "subject": identity.subject.hex(), "derived_public": identity.derived_public.hex(),
                        "kms_root": identity.expected_kms_root.hex(),
                        "status": "policy-gated; no fixed registration proof"}))

    @app.post("/admission/proof")
    def admission():
        return jsonify(_wire(participant.admission_proof(_request(request.get_json(force=True)))))

    @app.post("/scope/action")
    def action():
        return jsonify(_wire(participant.action_signatures(_request(request.get_json(force=True)))))

    @app.post("/peer/prepare")
    def prepare():
        return jsonify(_wire(participant.prepare_peer()))

    @app.post("/peer/propose")
    def propose():
        body=request.get_json(force=True)
        return jsonify(_wire(participant.propose_peer(_hex(body.get("session_id"),32),
                                                _hex(body.get("transcript")),
                                                _hex(body.get("peer_public_key")))))

    @app.post("/peer/accept")
    def accept():
        body=request.get_json(force=True)
        return jsonify(_wire(participant.accept_peer(_hex(body.get("session_id"),32),
                                               _hex(body.get("transcript")),
                                               _hex(body.get("peer_signature")),
                                               _hex(body.get("peer_public_key")))))

    @app.post("/scope/bootstrap")
    def bootstrap():
        body=request.get_json(force=True)
        return jsonify(_wire(participant.bootstrap(_hex(body.get("scope"),32))))

    @app.post("/scope/transfer")
    def transfer():
        body=request.get_json(force=True)
        return jsonify(_wire(participant.transfer(_hex(body.get("transcript")),
                                                _hex(body.get("acceptance_signature")))))

    @app.post("/scope/receive")
    def receive():
        body=request.get_json(force=True)
        return jsonify(_wire(participant.receive(_hex(body.get("transcript")),
                                           _hex(body.get("envelope")),
                                           _hex(body.get("parcel_signature")))))

    @app.post("/graffiti/sign")
    def graffiti():
        body=request.get_json(force=True)
        return jsonify(_wire(participant.sign_graffiti(_hex(body.get("category_scope"),32),
                                                 body.get("suffix"))))

    return app


if __name__ == "__main__":
    from dstack.live import create_supervised_app
    app = create_supervised_app()
    app.config["MAX_CONTENT_LENGTH"] = 32768
    app.run(host="0.0.0.0", port=8080, threaded=False, debug=False)
