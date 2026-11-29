"""Repository decoders for the GitHub Actions browser (not GitHub, Sigstore, or in-toto tools).

json_tree: JSON value -> node tree with native keys in file order. Base64 strings named in
  B64 carry their decoded byte length, hex digests their byte length; Rekor's canonicalizedBody is shown decoded inside
  base64( ... ), like a CBOR << >> wrapper.
seg, diag_text, openssl_tree: shared helpers from tree.py (../common/tree.py).
claims_tree: the Fulcio 1.3.6.1.4.1.57264.1.* extensions, each value DER-decoded.
compare_tree: per-run facts from signed bundles and unsigned GitHub run records, side by side.
A node is {p: path, k: key, v: scalar | c: children, o/e: open/close, m: comment, n: bytes}.
"""
import base64
import hashlib
import json
import re

from cryptography import x509

from tree import diag_text, openssl_tree, seg  # noqa: F401  (shared helpers in ../common)

B64 = {'payload', 'sig', 'rawBytes', 'signedEntryTimestamp', 'rootHash', 'keyId', 'signature', 'verifier', 'hashes'}
FULCIO = '1.3.6.1.4.1.57264.1.'
# Names from the docstrings of sigstore-python 4.2.0 sigstore/verify/policy.py; .23 and .24 are not named there.
NAMES = {1: 'OIDC issuer (legacy)', 2: 'GitHub Actions workflow trigger', 3: 'GitHub Actions workflow commit SHA',
         4: 'GitHub Actions workflow name', 5: 'GitHub Actions workflow repository', 6: 'GitHub Actions workflow ref',
         8: 'OIDC issuer (V2)', 9: 'OIDC Build Signer URI', 10: 'OIDC Build Signer Digest', 11: 'OIDC Runner Environment',
         12: 'OIDC Source Repository URI', 13: 'OIDC Source Repository Digest', 14: 'OIDC Source Repository Ref',
         15: 'OIDC Source Repository Identifier', 16: 'OIDC Source Repository Owner URI',
         17: 'OIDC Source Repository Owner Identifier', 18: 'OIDC Build Config URI', 19: 'OIDC Build Config Digest',
         20: 'OIDC Build Trigger', 21: 'OIDC Run Invocation URI', 22: 'Source Repository Visibility'}


def json_tree(value, path='', key=None, b64=False):
    node = {'p': path}
    if key is not None:
        node['k'] = json.dumps(key)
    if isinstance(value, dict):
        kids = []
        for k, v in value.items():
            if k == 'canonicalizedBody':
                raw = base64.b64decode(v, validate=True)
                body = json_tree(json.loads(raw), f'{path}/{k}', k)
                body.update(o='base64({', e='})', m=f'decoded JSON, {len(raw)} bytes')
                kids.append(body)
            else:
                kids.append(json_tree(v, f'{path}/{seg(k)}', k, k in B64))
        node.update(o='{', e='}', c=kids)
    elif isinstance(value, list):
        node.update(o='[', e=']', c=[json_tree(v, f'{path}/{i}', None, b64) for i, v in enumerate(value)])
    else:
        node['v'] = json.dumps(value, ensure_ascii=False)
        if b64 and isinstance(value, str):
            node['n'] = len(base64.b64decode(value, validate=True))
        elif isinstance(value, str) and re.fullmatch('[0-9a-f]{64,}', value):
            node['n'] = len(value) // 2
    return node


def der_string(raw):
    """(ASN.1 type, text) for a DER UTF8String extension value; legacy .1-.6 values are raw octets."""
    if raw[0] != 0x0c:
        return 'raw octets', raw.decode()
    n, off = raw[1], 2
    if n & 0x80:
        off = 2 + (n & 0x7f)
        n = int.from_bytes(raw[2:off], 'big')
    if off + n != len(raw):
        raise ValueError('Trailing bytes after UTF8String')
    return 'UTF8String', raw[off:].decode()


def fulcio_claims(cert):
    return {e.oid.dotted_string: der_string(e.value.value) for e in cert.extensions
            if e.oid.dotted_string.startswith(FULCIO)}


def claims_tree(der):
    cert = x509.load_der_x509_certificate(der)
    kids = []
    for oid, (kind, text) in fulcio_claims(cert).items():
        arc = int(oid.rsplit('.', 1)[1])
        kids.append({'p': '/' + oid, 'k': oid, 'v': json.dumps(text), 'm': f"{NAMES.get(arc, 'unnamed in sigstore-python 4.2.0')} · {kind}"})
    return {'p': '', 'k': 'Fulcio leaf extensions', 'o': '{', 'e': '}', 'm': 'OID arc 1.3.6.1.4.1.57264.1, certificate order', 'c': kids}


def statement(bundle):
    return base64.b64decode(bundle['dsseEnvelope']['payload'], validate=True)


def leaf(bundle):
    return base64.b64decode(bundle['verificationMaterial']['certificate']['rawBytes'], validate=True)


def run_of(bundle):
    return fulcio_claims(x509.load_der_x509_certificate(leaf(bundle)))[FULCIO + '21'][1].split('/actions/runs/')[1].split('/')[0]


def log_group(log, name):
    """Lines of one ##[group] block of a GitHub job log, without timestamps."""
    lines = [l.split('Z ', 1)[1] for l in log.splitlines() if '\tSet up job\t' in l]
    start = lines.index('##[group]' + name)
    return lines[start + 1:lines.index('##[endgroup]', start)]


def arm_facts(bundle, jobs, log):
    """Signed and unsigned facts for one run. Signed: statement and certificate. Unsigned: jobs API and job log."""
    st = json.loads(statement(bundle))
    claims = {k.rsplit('.', 1)[1]: v[1] for k, v in fulcio_claims(x509.load_der_x509_certificate(leaf(bundle))).items()}
    job = json.loads(jobs)['jobs'][0]
    image = log_group(log, 'VM Image') if '##[group]VM Image' in log else log_group(log, 'Runner Image')[:2]
    return {'subject': st['subject'][0]['digest']['sha256'],
            'runner_environment': claims['11'], 'source_digest': claims['13'], 'build_signer': claims['9'],
            'issuer': claims['8'], 'trigger': claims['20'], 'visibility': claims['22'],
            'predicate_runner_environment': st['predicate']['buildDefinition']['internalParameters']['github']['runner_environment'],
            'rekor': bundle['verificationMaterial']['tlogEntries'][0]['logIndex'],
            'runner': f"{job['runner_name']}, runner group {job['runner_group_id']} ({job['runner_group_name']})",
            'image': '; '.join(image), 'run': str(job['run_id'])}


def compare_tree(arms, expected, compile_arms, source_line):
    """arms/compile_arms: {label: arm_facts}. expected: {label: text} derived from retained source files."""
    def field(group, key, values, comment=None):
        node = {'p': f'/{group}/{seg(key)}', 'k': key, 'o': '', 'c': [
            {'p': f'/{group}/{seg(key)}/{seg(a)}', 'k': a, 'v': v} for a, v in values.items()]}
        return dict(node, m=comment) if comment else node

    def same(group, key, facts, comment):
        values = {f[key] for f in facts.values()}
        if len(values) != 1:
            raise ValueError('Expected identical values for ' + key)
        return {'p': f'/{group}/{seg(key)}', 'k': key, 'v': values.pop(), 'm': comment}

    per = lambda facts, key: {a: f[key] for a, f in facts.items()}
    return {'p': '', 'k': 'honest and substituted runs', 'o': '', 'm': 'baseline · control · substituted', 'c': [
        {'p': '/expected', 'k': 'expected from retained source', 'o': '', 'm': 'repository recomputation', 'c': [
            {'p': f'/expected/{seg(k)}', 'k': k, 'v': v} for k, v in expected.items()]},
        {'p': '/signed-same', 'k': 'signed, identical in all three', 'o': '', 'm': 'certificate extensions', 'c': [
            same('signed-same', 'runner_environment', arms, '.11'), same('signed-same', 'issuer', arms, '.8'),
            same('signed-same', 'trigger', arms, '.20'),
            same('signed-same', 'predicate_runner_environment', arms, 'statement, runner-written')]},
        {'p': '/signed-differ', 'k': 'signed, differs', 'o': '', 'm': 'statement and certificate', 'c': [
            field('signed-differ', 'subject', per(arms, 'subject'), 'answer.txt sha256'),
            field('signed-differ', 'build_signer', per(arms, 'build_signer'), '.9 workflow'),
            field('signed-differ', 'source_digest', per(arms, 'source_digest'), '.13 commit'),
            field('signed-differ', 'rekor logIndex', per(arms, 'rekor'))]},
        {'p': '/unsigned', 'k': 'not in the attestation', 'o': '', 'm': 'jobs API and job log', 'c': [
            field('unsigned', 'runner', per(arms, 'runner')), field('unsigned', 'image', per(arms, 'image'), 'Set up job log')]},
        {'p': '/compile', 'k': 'compile variant (build.yml)', 'o': '', 'm': 'gcc -O2 -o hello hello.c', 'c': [
            {'p': '/compile/source', 'k': 'hello.c at 16b7c64c', 'v': source_line},
            same('compile', 'build_signer', compile_arms, '.9, both runs'),
            field('compile', 'source_digest', per(compile_arms, 'source_digest'), '.13 commit'),
            same('compile', 'runner_environment', compile_arms, '.11, both runs'),
            field('compile', 'subject', per(compile_arms, 'subject'), 'hello sha256'),
            field('compile', 'runner', per(compile_arms, 'runner')), field('compile', 'image', per(compile_arms, 'image')),
            {'p': '/compile/binaries', 'k': 'hello binaries', 'v': 'not retained', 'm': 'digests and source only'}]}]}


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()
