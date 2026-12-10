"""Silicon Labs light-client sizes, timings and duty cycle (Sec. 7.1, App. G) from the recorded hardware run."""
import json
from pathlib import Path

R = Path(__file__).resolve().parents[2]
s = json.loads((R / 'attestation-browsers/silabs-finality/evidence/run/summary.json').read_text())
cases = {c['name']: c for c in json.loads((R / 'data/silabs/finality/consensus-final-image.json').read_text())}
bls = json.loads((R / 'data/silabs/finality/bls-hardware.json').read_text())

print(f"signed flash payload {s['signed_flash_payload_bytes']:,} B; static BSS {s['static_bss_bytes']:,} B; "
      f"max consensus stack {max(c['stack_bytes'] for c in cases.values()):,} B "
      f"(summary: {s['max_observed_consensus_stack_bytes']:,} B); clock {s['configured_cpu_hz']/1e6:g} MHz")
committee = {c['committee_bytes'] for c in bls}
print(f"committee bytes {committee} = 512 x 96: {committee == {512 * 96}}")
boot, rot, fin = cases['bootstrap']['ms'], max(cases['update-0']['ms'], cases['update-1']['ms']), cases['finality']['ms']
print(f"bootstrap (new committee) {boot:,} ms; committee-rotation updates {cases['update-0']['ms']:,} / "
      f"{cases['update-1']['ms']:,} ms; retained-committee finality {fin:,} ms")
period, epoch = 256 * 32 * 12, 32 * 12
duty = rot / 1000 / period + fin / 1000 / epoch
print(f"duty cycle: {rot/1000:.3f} s per {period/3600:.1f} h + {fin/1000:.3f} s per {epoch/60:.1f} min = {duty:.2%}")
