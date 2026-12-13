"""IssueOps on anvil: deploy with the v1 approved build, then feed issue bodies to tools/issueops.py.

Real keys from the Mac mini (2026-11-24), as enroll arguments only: the live v1 key (contracts/test/fixtures/v1-capture.json)
enrolls through Apple's chain on anvil; its only assertion is over a v1 context, so its check-in is refused.
Successful check-ins use a software P-256 key set with TestAttest.setKey, asserting with the real v1 authenticator
data (approved CDHash, counter rewritten), so the CDHash, counter and signature checks are the real verifier's."""
import base64, hashlib, json, os, subprocess, time
from pathlib import Path

import cbor2, pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from eth_abi import decode

import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import issueops

RPC = "http://127.0.0.1:18547"
KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"  # anvil account 0
FIX = ROOT / "tests" / "fixtures"
CHIP, CHIP_ID, DEVICE = b"Apple M4 Pro".ljust(32, b"\0"), 0x6040, hashlib.sha256(b"test device").digest()
APPROVED = bytes.fromhex("b24b66b469072ab69ded9094e26c032c71535b0eae8c726bf31ea11d271d00b8")
LIVE = json.loads((ROOT / "contracts/test/fixtures/v1-capture.json").read_text())
_, LIVE_AUTH, r, s = decode(["bytes32", "bytes", "uint256", "uint256"], bytes.fromhex(LIVE["proof"][2:]))
LIVE_ASSERTION = cbor2.dumps({"signature": encode_dss_signature(r, s), "authenticatorData": LIVE_AUTH})


@pytest.fixture(scope="module")
def d():
    anvil = subprocess.Popen(["anvil", "--port", "18547", "--timestamp", str(LIVE["at"]), "--disable-code-size-limit", "--gas-limit", "100000000", "--hardfork", "osaka"],
                             stdout=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        c = ROOT / "contracts"
        # Base has the P-256 precompile (RIP-7212) at 0x100; anvil gets the same verifier the forge tests etch there.
        code = subprocess.run(["forge", "inspect", "P256Verifier", "deployedBytecode"], cwd=c, check=True, capture_output=True, text=True).stdout.strip()
        issueops.cast("rpc", "--rpc-url", RPC, "anvil_setCode", "0x0000000000000000000000000000000000000100", code)
        cds = json.loads(subprocess.run(["forge", "create", "src/CDRegistry.sol:CDRegistry", "--rpc-url", RPC, "--private-key", KEY, "--broadcast", "--json"],
                                        cwd=c, check=True, capture_output=True, text=True).stdout)["deployedTo"]
        subprocess.run(["forge", "script", "script/Deploy.s.sol", "--rpc-url", RPC, "--private-key", KEY, "--broadcast", "--slow"], cwd=c, check=True,
                       stdout=subprocess.DEVNULL, env={**os.environ, "CDS": cds, "BUILD": "test/fixtures/v1-dev.json", "LOCAL_INTERMEDIATE": LIVE["intermediate"], "OUT": "deployments/anvil.json"})
        yield json.loads((c / "deployments/anvil.json").read_text())
    finally:
        anvil.terminate()


def context(d, kind, middle):
    return hashlib.sha256(f"app-attest-tutorial/guestbook/{kind}/1".encode() + d["chainid"].to_bytes(32, "big") + bytes.fromhex(d["guestbook"][2:])
                          + middle + CHIP + CHIP_ID.to_bytes(4, "big") + DEVICE).digest()


class SoftKey:
    def __init__(self, d, cdhash=APPROVED):
        self.k = ec.generate_private_key(ec.SECP256R1())
        n = self.k.public_key().public_numbers()
        self.kid = hashlib.sha256(n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")).digest()
        issueops.send(RPC, KEY, d["verifier"], issueops.cast("calldata", "setKey(bytes32,uint256,uint256)", "0x" + self.kid.hex(), str(n.x), str(n.y)))
        self.auth = LIVE_AUTH.replace(APPROVED, cdhash)
        self.counter = 0

    def assert_(self, ctx):
        self.counter += 1
        auth = self.auth[:33] + self.counter.to_bytes(4, "big") + self.auth[37:]
        return cbor2.dumps({"signature": self.k.sign(hashlib.sha256(auth + ctx).digest(), ec.ECDSA(hashes.SHA256())), "authenticatorData": auth})


def make_blob(d, key=LIVE, soft=None, handle="octocat", to=None, sign_handle=None):
    b64 = lambda x: base64.b64encode(x).decode()
    h = lambda k: b64(bytes.fromhex(key[k][2:]))
    b = {"chainid": str(d["chainid"]), "contract": d["guestbook"], "handle": handle, "chip": "0x" + CHIP.hex(), "chipId": hex(CHIP_ID),
         "device": "0x" + DEVICE.hex(), "cert": h("cert"), "authData": h("auth"), "clientData": h("clientData"), "keyId": h("kid"), "checkin": b64(LIVE_ASSERTION)}
    if soft:
        b["keyId"] = b64(soft.kid)
        b["checkin"] = b64(soft.assert_(context(d, "checkin", (sign_handle or handle).encode())))
        if to:
            b["to"], b["claim"] = to, b64(soft.assert_(context(d, "claim", bytes.fromhex(to[2:]))))
    return "### Blob\n\n" + blob_text(b) + "\n"


def blob_text(b):
    return "attest-guestbook/1:" + base64.b64encode(json.dumps(b).encode()).decode()


def run(d, body, author="octocat"):
    return issueops.process(body, author, d, RPC, KEY)


def test_contexts_match_contract(d):
    got = issueops.cast("call", "--rpc-url", RPC, d["guestbook"], "checkinContext(string,bytes32,uint32,bytes32)(bytes32)", "octocat", "0x" + CHIP.hex(), str(CHIP_ID), "0x" + DEVICE.hex())
    assert got == "0x" + context(d, "checkin", b"octocat").hex()


def test_real_key_enrolls_then_v1_assertion_refused(d):
    with pytest.raises(RuntimeError, match="assertion signature"):
        run(d, make_blob(d))
    assert issueops.cast("call", "--rpc-url", RPC, d["verifier"], "keys(bytes32)(uint256,uint256,uint64,uint32,bool)", LIVE["kid"]).split()[-1] == "true"


def test_checkin_and_claim(d):
    k = SoftKey(d)
    txs = run(d, make_blob(d, soft=k))
    assert set(txs) == {"checkIn"}
    txs = run(d, make_blob(d, soft=k, to="0x97883cb4B2f21530277F86490d8881654E36E6aA"))
    assert set(txs) == {"checkIn", "claim"}
    page = issueops.render(d, RPC, "https://example.invalid")
    assert page.count('href="https://github.com/octocat"') == 2 and "(token)" in page and "Apple M4 Pro" in page


def test_edited_handle_refused(d):
    with pytest.raises(RuntimeError, match="assertion signature"):
        run(d, make_blob(d, soft=SoftKey(d), handle="mallory", sign_handle="octocat"), author="mallory")


def test_replay_refused(d):
    body = make_blob(d, soft=SoftKey(d))
    run(d, body)
    with pytest.raises(RuntimeError, match="assertion replay"):
        run(d, body)


def test_wrong_cdhash_refused(d):
    with pytest.raises(RuntimeError, match="build not admitted"):
        run(d, make_blob(d, soft=SoftKey(d, cdhash=hashlib.sha256(b"another build").digest())))


def test_author_must_be_signed_handle(d):
    with pytest.raises(AssertionError, match="is by 'mallory'"):
        run(d, make_blob(d, soft=SoftKey(d)), author="mallory")


def test_workflow_commands(d, tmp_path):
    """The workflow's shell steps, with the issue-form body and the deployment file."""
    dep = tmp_path / "deployment.json"
    dep.write_text(json.dumps(d))
    body = make_blob(d, soft=SoftKey(d)).replace("### Blob\n\n", "### Blob\n\n```text\n") + "```\n"
    out = subprocess.run(["python3", str(ROOT / "tools/issueops.py"), "process", str(dep), RPC], input=body, capture_output=True, text=True, check=True,
                         env={**os.environ, "ISSUE_AUTHOR": "Octocat", "RELAYER_KEY": KEY}).stdout
    (tmp_path / "txs.json").write_text(out)
    comment = subprocess.run(["jq", "-r", "--arg", "e", "https://x", '"Checked on chain:\\n" + ([to_entries[] | "- \\(.key): \\($e)/tx/\\(.value)"] | join("\\n"))',
                              str(tmp_path / "txs.json")], capture_output=True, text=True, check=True).stdout
    assert comment.startswith("Checked on chain:\n- checkIn: https://x/tx/0x")
    page = subprocess.run(["python3", str(ROOT / "tools/issueops.py"), "render", str(dep), RPC, "https://x"], capture_output=True, text=True, check=True).stdout
    assert "octocat" in page
