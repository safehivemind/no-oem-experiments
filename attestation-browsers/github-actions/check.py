#!/usr/bin/env python3
"""Check the GitHub Actions page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every object into the displayed tree.
python3 check.py --crypto  also: sigstore-python 4.2.0 Verifier.verify_dsse on all five bundles
                           against the retained trusted root (no network), the unchanged
                           repository verify.py, the substitution predicates, and negative
                           controls that must be rejected.
Needs cryptography (both modes) and sigstore==4.2.0 (--crypto); openssl on PATH.
"""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
import decode  # noqa: E402

E = 'evidence/'
MAIN = '32432324709'
ARMS = {'baseline': '32422072114', 'control': '32424532552', 'substituted': MAIN}
COMPILE = {'control': '32667660392', 'substituted': '32670271551'}
RUNS = {**{v: k for k, v in ARMS.items()}, **{v: 'compile ' + k for k, v in COMPILE.items()}}
STATEMENT = E + f'statements/run-{MAIN}.intoto.json'
TRUSTED_ROOT = E + 'trust/trusted_root.json'
TARGETS = E + 'trust/targets.json'
HELLO = E + 'runs/compile/hello.c-at-attested-commit.c'
CERTS = [E + f'certs/leaf-run-{MAIN}.pem', E + 'certs/fulcio-intermediate.pem', E + 'certs/fulcio-root.pem']
ISSUER = 'https://token.actions.githubusercontent.com'
REPO = 'https://github.com/gh-zktls-tester/capture-test'


def bundle_path(run):
    return E + f'bundles/run-{run}.sigstore.json'


def run_file(run, name):
    return E + f'runs/{run}/{name}'


def load(root, run):
    return json.loads((root / bundle_path(run)).read_text())


def workflow_output(yml):
    """The bytes `run: echo X > answer.txt` writes under bash: X followed by a newline."""
    m = re.fullmatch(r'.*\n      - run: echo (\S+) > answer\.txt\n.*', yml, re.S)
    return m.group(1) + '\n'


def hello_line(src):
    return re.search(r'printf\((".*?")\);', src).group(0)


def ca_ders(root):
    cas = json.loads((root / TRUSTED_ROOT).read_text())['certificateAuthorities']
    live = [c for c in cas if 'end' not in c['validFor']]
    if len(live) != 1:
        raise ValueError('Expected one open-ended Fulcio CA in the trusted root')
    return [base64.b64decode(c['rawBytes']) for c in live[0]['certChain']['certificates']]


def pems(root):
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    return [x509.load_der_x509_certificate(d).public_bytes(Encoding.PEM) for d in [decode.leaf(load(root, MAIN))] + ca_ders(root)]


def openssl_text(root):
    return '\f\n'.join(subprocess.run(['openssl', 'x509', '-in', str(root / r), '-text', '-noout', '-certopt', 'ext_dump'],
                                      capture_output=True, text=True, check=True).stdout for r in CERTS)


def arms(root, runs):
    out = {}
    for label, run in runs.items():
        f = decode.arm_facts(load(root, run), (root / run_file(run, 'jobs.json')).read_text(), (root / run_file(run, 'log.txt')).read_text())
        if f['run'] != run or decode.run_of(load(root, run)) != run:
            raise ValueError('Bundle or jobs record belongs to another run: ' + run)
        out[label] = f
    return out


def expected(root):
    """From the four.yml files retained for the runs whose certificate names four.yml (collect.sh always fetched four.yml)."""
    runs = [r for r in ARMS.values() if decode.arm_facts(load(root, r), (root / run_file(r, 'jobs.json')).read_text(),
                                                         (root / run_file(r, 'log.txt')).read_text())['build_signer'] == f'{REPO}/.github/workflows/four.yml@refs/heads/main']
    outs = {workflow_output((root / run_file(r, 'workflow-at-attested-commit.yml')).read_text()) for r in runs}
    if runs != [ARMS['baseline'], MAIN] or len(outs) != 1:
        raise ValueError('Expected identical four.yml at the baseline and substituted commits')
    out = outs.pop()
    return {'workflow step': 'run: echo 4 > answer.txt', 'bytes written by that step': json.dumps(out),
            'sha256 of those bytes': decode.sha256_text(out), 'sha256("5\\n")': decode.sha256_text('5\n')}


def trees(root):
    main = load(root, MAIN)
    payload = (root / STATEMENT).read_bytes()
    return {'statement': dict(decode.json_tree(json.loads(payload)), k='in-toto Statement', m=f'DSSE payload, {len(payload)} bytes'),
            'claims': decode.claims_tree(decode.leaf(main)),
            'bundle': dict(decode.json_tree(main), k='Sigstore bundle'),
            'compare': decode.compare_tree(arms(root, ARMS), expected(root), arms(root, COMPILE), hello_line((root / HELLO).read_text()))}


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    for key, tree in trees(root).items():
        if tree != objs[key]['tree']:
            raise ValueError('Displayed tree differs from re-decoded evidence: ' + key)
        if (root / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Decoder output differs from re-decoded evidence: ' + key)
    if (root / STATEMENT).read_bytes() != decode.statement(load(root, MAIN)):
        raise ValueError('Retained statement is not the DSSE payload of the bundle')
    if [(root / p).read_bytes() for p in CERTS] != pems(root):
        raise ValueError('Retained PEM certificates differ from the bundle and trusted root')
    parts = (root / objs['cert']['decoder']['output']).read_text()
    if parts != openssl_text(root):
        raise ValueError('Stored openssl output differs from a fresh openssl run')
    certs = objs['cert']['tree']['c']
    if len(certs) != 3 or any(n['c'] != decode.openssl_tree(t, n['p']) for n, t in zip(certs, parts.split('\f\n'))):
        raise ValueError('Displayed certificate tree differs from stored openssl output')
    listed = json.loads((root / TARGETS).read_text())['signed']['targets']['trusted_root.json']['hashes']['sha256']
    if hashlib.sha256((root / TRUSTED_ROOT).read_bytes()).hexdigest() != listed:
        raise ValueError('trusted_root.json differs from the hash listed in the retained TUF targets metadata')
    for p in root.rglob('*'):
        if p.is_file() and re.search(rb'blob\.core\.windows\.net/[^"\s]*[?&]sig=', p.read_bytes()):
            raise ValueError('Signed storage URL present: ' + str(p.relative_to(root)))
    return model, summary


def crypto(root):
    from importlib.metadata import version
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from sigstore import dsse
    from sigstore.errors import VerificationError
    from sigstore.hashes import Hashed
    from sigstore_models.common.v1 import HashAlgorithm
    from sigstore.models import Bundle, TrustedRoot
    from sigstore.verify import Verifier, policy

    trusted = json.loads((root / TRUSTED_ROOT).read_text())

    def verifier(tr=trusted):
        with tempfile.NamedTemporaryFile('w', suffix='.json') as f:
            f.write(json.dumps(tr))
            f.flush()
            return Verifier(trusted_root=TrustedRoot.from_file(f.name))

    def identity(run):
        workflow = 'build.yml' if run in COMPILE.values() else 'four22.yml' if run == ARMS['control'] else 'four.yml'
        return policy.Identity(identity=f'{REPO}/.github/workflows/{workflow}@refs/heads/main', issuer=ISSUER)

    def verify(b, pol=None, v=None):
        kind, payload = (v or verifier()).verify_dsse(Bundle.from_json(json.dumps(b)), pol or identity(MAIN))
        if kind != 'application/vnd.in-toto+json':
            raise ValueError('Unexpected DSSE payload type')
        return json.loads(payload)

    def rejects(fn):
        try:
            fn()
        except (ValueError, VerificationError, InvalidSignature, KeyError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()[:240]
        raise ValueError('Negative control was accepted')

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def flip_b64(s, i):
        raw = bytearray(base64.b64decode(s))
        raw[i] ^= 1
        return base64.b64encode(bytes(raw)).decode()

    def altered(path, fn):
        b = copy.deepcopy(main)
        node = b
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = fn(node[path[-1]])
        return b

    main = load(root, MAIN)
    runs = {run: load(root, run) for run in RUNS}
    statements = {run: verify(b, identity(run)) for run, b in runs.items()}
    subject = lambda run: statements[run]['subject'][0]['digest']['sha256']
    exp = expected(root)
    honest = exp['sha256 of those bytes']
    facts = arms(root, ARMS)

    for run, st in statements.items():
        if json.loads(decode.statement(runs[run])) != st:
            raise ValueError('Verified payload differs from the displayed statement')
    for label in ('baseline', 'control'):
        require(subject(ARMS[label]) == honest, f'{label} subject differs from the reconstructed expected digest')
    require(subject(MAIN) == decode.sha256_text('5\n'), 'substituted subject is not sha256("5\\n")')

    claims = {k.rsplit('.', 1)[1]: v[1] for k, v in decode.fulcio_claims(
        x509.load_der_x509_certificate(decode.leaf(main))).items()}
    pred = statements[MAIN]['predicate']
    written = {'9': pred['runDetails']['builder']['id'], '11': pred['buildDefinition']['internalParameters']['github']['runner_environment'],
               '13': pred['buildDefinition']['resolvedDependencies'][0]['digest']['gitCommit'],
               '21': pred['runDetails']['metadata']['invocationId'], '12': pred['buildDefinition']['externalParameters']['workflow']['repository']}
    require(all(claims[k] == v for k, v in written.items()), 'runner-written predicate differs from certificate claims')

    with tempfile.TemporaryDirectory() as tmp:
        def run_verify_py(b):
            listing = Path(tmp) / 'listing.json'
            listing.write_text(json.dumps({'attestations': [{'bundle': b}]}))
            return subprocess.run([sys.executable, str(root / E / 'tools/verify.py'), str(listing), MAIN], capture_output=True, text=True)
        existing = run_verify_py(main)
        require(existing.returncode == 0 and json.loads(existing.stdout)['subject'] == subject(MAIN), 'verify.py did not accept the bundle')
        bad = run_verify_py(altered(['dsseEnvelope', 'signatures'], lambda s: [dict(s[0], sig=flip_b64(s[0]['sig'], 10))]))
        existing_negative = f'rejected: exit {bad.returncode}' if bad.returncode else None
        require(existing_negative, 'verify.py accepted an altered signature')

    other = runs[ARMS['control']]
    no_ca = copy.deepcopy(trusted)
    no_ca['certificateAuthorities'] = [c for c in no_ca['certificateAuthorities'] if 'end' in c['validFor']]
    no_rekor = copy.deepcopy(trusted)
    no_rekor['tlogs'] = [t for t in no_rekor['tlogs'] if t['baseUrl'] != 'https://rekor.sigstore.dev']
    leaf_der = decode.leaf(main)
    key_at = leaf_der.index(bytes.fromhex('0437f4b801bd75a08e67')) + 12
    payload = decode.statement(main)
    negative = {
        'statement_subject_digest_edited': rejects(lambda: verify(altered(['dsseEnvelope', 'payload'], lambda s: base64.b64encode(
            payload.replace(subject(MAIN).encode(), honest.encode())).decode()))),
        'dsse_signature_byte_flipped': rejects(lambda: verify(altered(['dsseEnvelope', 'signatures'], lambda s: [dict(s[0], sig=flip_b64(s[0]['sig'], 10))]))),
        'leaf_certificate_public_key_byte_flipped': rejects(lambda: verify(altered(['verificationMaterial', 'certificate', 'rawBytes'], lambda s: flip_b64(s, key_at)))),
        'trusted_root_without_current_fulcio_ca': rejects(lambda: verify(main, v=verifier(no_ca))),
        'trusted_root_without_rekor_key': rejects(lambda: verify(main, v=verifier(no_rekor))),
        'rekor_signed_entry_timestamp_byte_flipped': rejects(lambda: verify(altered(['verificationMaterial', 'tlogEntries'], lambda t: [
            dict(t[0], inclusionPromise={'signedEntryTimestamp': flip_b64(t[0]['inclusionPromise']['signedEntryTimestamp'], 12)})]))),
        'rekor_inclusion_proof_hash_flipped': rejects(lambda: verify(altered(['verificationMaterial', 'tlogEntries'], lambda t: [
            dict(t[0], inclusionProof=dict(t[0]['inclusionProof'], hashes=[flip_b64(t[0]['inclusionProof']['hashes'][0], 0)] + t[0]['inclusionProof']['hashes'][1:]))]))),
        'rekor_entry_from_control_run_spliced_in': rejects(lambda: verify(altered(['verificationMaterial', 'tlogEntries'], lambda t: other['verificationMaterial']['tlogEntries']))),
        'identity_policy_expects_build_yml': rejects(lambda: verify(main, pol=policy.Identity(identity=REPO + '/.github/workflows/build.yml@refs/heads/main', issuer=ISSUER))),
        'commit_policy_expects_baseline_commit': rejects(lambda: verify(main, pol=policy.AllOf([identity(MAIN), policy.OIDCSourceRepositoryDigest(facts['baseline']['source_digest'])]))),
        'consumer_file_is_the_honest_bytes': rejects(lambda: require(dsse.Statement(payload)._matches_digest(
            Hashed(algorithm=HashAlgorithm.SHA2_256, digest=bytes.fromhex(honest))), 'sigstore-python Statement._matches_digest: no subject for sha256 of "4\\n"')),
        'reconstructed_reference_vs_substituted_subject': rejects(lambda: require(subject(MAIN) == honest, 'subject differs from the digest reconstructed from the workflow')),
        'existing_verify_py_signature_byte_flipped': existing_negative,
    }
    accepted = {
        'runner_environment_equals_github_hosted': {label: f['runner_environment'] for label, f in facts.items()},
        'repository_and_workflow_identity_policy': 'accepted for the substituted run (Identity SAN four.yml@refs/heads/main, issuer ' + ISSUER + ')',
        'commit_policy_with_attested_commit': verify(main, pol=policy.AllOf([identity(MAIN), policy.OIDCSourceRepositoryDigest(claims['13'])])) and 'accepted',
    }
    return {
        'sigstore_python_verify_dsse': {f'{RUNS[run]} {run}': f"pass: subject {subject(run)[:16]}…, Rekor {runs[run]['verificationMaterial']['tlogEntries'][0]['logIndex']}"
                                        for run in runs},
        'verifier': 'sigstore-python ' + version('sigstore') + ' Verifier.verify_dsse, trusted root from ' + TRUSTED_ROOT + ' (no TUF refresh, no network)',
        'existing_verify_py': 'pass: DSSE signature under the certified key; subject ' + json.loads(existing.stdout)['subject'],
        'reconstructed_expected_subject': f"{exp['workflow step']} writes {exp['bytes written by that step']}; sha256 {honest}",
        'baseline_and_control_subjects': 'pass: both equal the reconstructed digest',
        'substituted_subject': f'{subject(MAIN)} = sha256("5\\n"), not the reconstructed digest',
        'runner_written_predicate_vs_certificate': 'pass: builder.id, runner_environment, gitCommit, invocationId, repository equal extensions .9 .11 .13 .21 .12',
        'accepted_by_identity_policies': accepted,
        'negative_controls': negative,
        'not_checked': ['gh attestation verify (gh 2.4.0 here has no attestation command; source not available offline): its 2026-08-23 run is a retained log only',
                        'TUF signatures on targets.json/root.json (only the trusted_root.json hash listed in targets.json is compared)',
                        'GitHub OIDC token signature and JWKS (Fulcio consumed the token; it is not in the bundle)',
                        'actions/attest and attest-build-provenance source (pinned by SHA in the job log, not included)',
                        'rebuild of the hello binaries (not retained; no reproducible-build reference)',
                        'certificate revocation (Fulcio issues 10-minute certificates; no CRL consulted)'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    _, result = validate(HERE)
    if args.crypto:
        result['crypto'] = crypto(HERE)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
