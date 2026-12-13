"""The guestbook's IssueOps steps, run by .github/workflows/checkin.yml and by tests/test_issueops.py on anvil.

issueops.py process DEPLOYMENT RPC   issue body on stdin, ISSUE_AUTHOR and RELAYER_KEY in the env; prints the txs
issueops.py render DEPLOYMENT RPC EXPLORER > guestbook.html     the page, from chain events only
Every call is simulated (cast call) before it is sent; a revert stops the run with the contract's reason."""
import html, json, os, re, subprocess, sys
from pathlib import Path

from eth_abi import decode

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blob


def cast(*a):
    p = subprocess.run(["cast", *a], capture_output=True, text=True)
    if p.returncode: raise RuntimeError(p.stderr.strip())
    return p.stdout.strip()


def send(rpc, key, to, data):
    cast("call", "--rpc-url", rpc, "--from", cast("wallet", "address", "--private-key", key), to, data)
    r = json.loads(cast("send", "--rpc-url", rpc, "--private-key", key, "--json", to, data))
    assert r["status"] == "0x1", f"transaction {r['transactionHash']} failed"
    return r["transactionHash"]


def process(body, author, d, rpc, key):
    m = re.search(r"attest-guestbook/1:[A-Za-z0-9+/=]+", body)
    assert m, "no attest-guestbook/1 blob in the issue"
    b = blob.parse(m.group(0))
    assert b["handle"].lower() == author.lower(), f"the blob signs handle {b['handle']!r}, but the issue is by {author!r}"
    assert int(b["chainid"]) == d["chainid"] and b["contract"].lower() == d["guestbook"].lower(), "the blob is for another deployment"
    c = blob.calls(b, bytes.fromhex(d["intermediate"][2:]))
    txs = {}
    if cast("call", "--rpc-url", rpc, d["verifier"], "keys(bytes32)(uint256,uint256,uint64,uint32,bool)", c["keyId"]).split()[-1] != "true":
        txs["enroll"] = send(rpc, key, d["verifier"], c["enroll"])
    txs["checkIn"] = send(rpc, key, d["guestbook"], c["checkIn"])
    if "claim" in c: txs["claim"] = send(rpc, key, d["guestbook"], c["claim"])
    return txs


def view(d, rpc, sig, *a):
    return cast("call", "--rpc-url", rpc, d["guestbook"], sig, *a).split()[0]


def render(d, rpc, explorer):
    n = int(view(d, rpc, "checkInCount()(uint256)"))
    blocks = sorted({view(d, rpc, "checkInBlocks(uint256)(uint256)", str(i)) for i in range(n)}, key=int)
    logs = [l for blk in blocks for l in json.loads(cast("logs", "--rpc-url", rpc, "--json", "--from-block", blk, "--to-block", blk,
                                                         "--address", d["guestbook"], "CheckIn(string,bytes32,bytes32,uint32,bytes32)"))]
    assert len(logs) == n, f"{n} check-ins on chain, {len(logs)} logs found"
    rows = []
    for l in logs:
        handle, chip, chip_id, cdhash = decode(["string", "bytes32", "uint32", "bytes32"], bytes.fromhex(l["data"][2:]))
        device, tx = l["topics"][1], l["transactionHash"]
        token = view(d, rpc, "info(uint256)(bytes32,uint32,bytes32,bytes32)", str(int(device, 16))) != "0x" + "00" * 32
        rows.append(f'<tr><td><a href="https://github.com/{html.escape(handle)}">{html.escape(handle)}</a></td>'
                    f'<td>{html.escape(chip.rstrip(bytes(1)).decode("ascii", "replace"))}</td><td>0x{chip_id:04x}</td>'
                    f'<td><code>{device[:10]}</code>{" (token)" if token else ""}</td><td><code>0x{cdhash.hex()[:8]}</code></td>'
                    f'<td><a href="{explorer}/tx/{tx}">{tx[:10]}</a></td></tr>')
    return ("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Attested Mac guestbook</title></head><body>"
            f"<h1>Macs that checked in through the attested app</h1><p>Guestbook contract <a href=\"{explorer}/address/{d['guestbook']}\">{d['guestbook']}</a>. "
            "Each row is a CheckIn event: an App Attest assertion from a copy of the approved build, checked on chain.</p>"
            "<table><tr><th>GitHub</th><th>Chip</th><th>chip-id</th><th>Device</th><th>App CDHash</th><th>Tx</th></tr>"
            + "".join(reversed(rows)) + "</table></body></html>\n")


if __name__ == "__main__":
    d = json.loads(Path(sys.argv[2]).read_text())
    if sys.argv[1] == "process":
        print(json.dumps(process(sys.stdin.read(), os.environ["ISSUE_AUTHOR"], d, sys.argv[3], os.environ["RELAYER_KEY"])))
    else:
        sys.stdout.write(render(d, sys.argv[3], sys.argv[4]))
