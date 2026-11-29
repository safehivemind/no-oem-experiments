# Silicon Labs participant and finality experiment

`rpc-client/` is the SiMG301 participant for the selected `DemoV1` run. TLS,
the chain reads and every peer or custody decision execute on the chip; the
serial host relays bytes (`host/peer_v1.py`). The chip keeps its admitted P-256
identity key in RAM until renewal or reboot. It reads `DemoV1` at the
transcript's finalized block and at the latest finalized block through its
pinned HTTPS RPC. This trusts that RPC; it is not a consensus proof.
`tests/test_peer_exchange_v1.py` runs the firmware exchange code natively
against the dstack participant on a local chain with the deployed runtime.
`light-client/` is the separate native Fulu consensus prototype. It is not
connected to `DemoV1` storage proofs. Both use external SDK/compiler inputs.

Start with `../docs/VERIFY.md` and `../data/silabs/` for the equipment-free reader
path. The lower-level receipt verifiers check hardware-token commitments under
an explicit certificate chain and firmware ARoT. Non-production/debug lifecycle
requires an explicit choice; it must be visible in the report.

The firmware files in this repository are development sources. Historical
hardware captures attest their recorded images, not arbitrary later rebuilds.
Fresh L1 policy addresses, measured firmware and enrollment are still required
for the new trio. Build/flash instructions are secondary to evidence replay.
