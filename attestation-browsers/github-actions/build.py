#!/usr/bin/env python3
"""Regenerate the GitHub Actions page (index.html, decoded/, sources/*.html) from the files in this directory.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR
"""
import argparse
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

from cryptography import x509

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402
import decode  # noqa: E402
import lib  # noqa: E402

LABEL = 'fig:attestation-schematics-other'
FIG = 'figures/attestation-schematics/'
VERIFY_RUN = '32670426653'


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'other-interfaces.svg').write_bytes((paper / FIG / 'other-interfaces.svg').read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'Three further interfaces',
            'caption': lib.tex_caption((paper / FIG / 'diagrams.tex').read_text(), LABEL),
            'correspondence': ('Bottom-left panel, “GitHub · Actions / Sigstore” (outlined). “CI” is the job’s runner; “Evidence” '
                               'is the DSSE-signed in-toto statement below; the dashed “Endorsements · public roots” path is the '
                               'Fulcio certificate, its Sigstore chain, and the Rekor entry. The rust Artifact → Evidence arrow is '
                               'the subject digest, which the runner computed and handed to the signing step.'),
            'highlight': {'x': 1, 'y': 47, 'w': 48, 'h': 45}, 'src': 'figure/other-interfaces.svg',
            'manuscript': (f'Manuscript source: paper/{FIG}diagrams.tex, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def decoded(key, tree, name, command):
    rel = f'decoded/{key}.txt'
    (HERE / rel).write_text('\n'.join(decode.diag_text(tree)) + '\n')
    return lib.decoder(HERE, rel, name, command)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)
    main_bundle = check.load(HERE, check.MAIN)
    bp = check.bundle_path

    trees = check.trees(HERE)
    decoders = {
        'statement': decoded('statement', trees['statement'], 'JSON view · repository decoder decode.py of the DSSE payload bytes',
                             f'decode.json_tree(json.loads(open("{check.STATEMENT}","rb").read()))'),
        'claims': decoded('claims', trees['claims'], 'Fulcio extension values, DER-decoded · repository decoder decode.py',
                          f'decode.claims_tree(<rawBytes of {bp(check.MAIN)}>)'),
        'bundle': decoded('bundle', trees['bundle'], 'JSON view · repository decoder decode.py (canonicalizedBody shown decoded)',
                          f'decode.json_tree(json.load(open("{bp(check.MAIN)}")))'),
        'compare': decoded('compare', trees['compare'], 'Comparison view · repository decoder decode.py compare_tree (not a GitHub tool)',
                           'check.trees(HERE)["compare"]'),
    }
    text = check.openssl_text(HERE)
    (HERE / 'decoded/certificate-chain.openssl.txt').write_text(text)
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    trees['cert'] = {'p': '', 'k': 'certificate chain', 'o': '', 'm': 'leaf → root', 'c': [
        {'p': f'/{i}', 'k': f'[{i}] {name}', 'o': '', 'c': decode.openssl_tree(t, f'/{i}')}
        for i, (name, t) in enumerate(zip(('Fulcio leaf (empty subject)', 'sigstore-intermediate', 'sigstore (root)'), text.split('\f\n')))]}
    decoders['cert'] = lib.decoder(HERE, 'decoded/certificate-chain.openssl.txt',
                                   f'openssl x509 -text -noout -certopt ext_dump, one block per certificate ({version})',
                                   'openssl x509 -in <pem> -text -noout -certopt ext_dump')

    facts = check.arms(HERE, check.ARMS)
    claims = {k.rsplit('.', 1)[1]: v for k, v in decode.fulcio_claims(x509.load_der_x509_certificate(decode.leaf(main_bundle))).items()}
    entry = main_bundle['verificationMaterial']['tlogEntries'][0]
    body = json.loads(base64.b64decode(entry['canonicalizedBody']))
    values = {
        'subject': json.loads(decode.statement(main_bundle))['subject'][0]['digest']['sha256'],
        'honest': check.expected(HERE)['sha256 of those bytes'],
        'integrated': datetime.fromtimestamp(int(entry['integratedTime']), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'payload_hash': body['spec']['payloadHash']['value'],
        'runner_b': facts['substituted']['runner'], 'image_b': facts['substituted']['image'],
        'runner_base': facts['baseline']['runner'], 'image_base': facts['baseline']['image'],
        **{f'c{k}': v[1] for k, v in claims.items()},
    }
    notes = lib.annotations(HERE, records, values)

    raws = {
        'statement': [lib.raw(HERE, check.STATEMENT, 'DSSE payload bytes (statement)'), lib.raw(HERE, bp(check.MAIN), 'Sigstore bundle')],
        'compare': [lib.raw(HERE, bp(r), f'Bundle {label}') for label, r in (('baseline', '32422072114'), ('control', '32424532552'), ('substituted', check.MAIN))]
        + [lib.raw(HERE, check.run_file(check.MAIN, 'workflow-at-attested-commit.yml'), 'Workflow at substituted commit'),
           lib.raw(HERE, check.run_file(check.MAIN, 'log.txt'), 'Job log (substituted)'), lib.raw(HERE, check.HELLO, 'hello.c at attested commit')],
        'claims': [lib.raw(HERE, check.CERTS[0], 'Fulcio leaf (PEM)')],
        'cert': [lib.raw(HERE, p, Path(p).name) for p in check.CERTS] + [lib.raw(HERE, check.TRUSTED_ROOT, 'Trusted root (TUF target)')],
        'bundle': [lib.raw(HERE, bp(check.MAIN), 'Sigstore bundle')],
    }
    objects = [
        dict(id='statement', title='In-toto statement signed on the runner',
             subtitle=f'DSSE payload · run {check.MAIN}, 2026-08-21 · substituted arm B',
             intro=('This is the object the signature covers. The runner’s attest step hashed answer.txt, wrote this JSON, and '
                    'signed it with a key Fulcio had certified a second earlier. Everything in it, the predicate included, was '
                    'assembled on the runner. Select a line to see its annotation.')),
        dict(id='compare', title='What changed between honest and substituted runs',
             subtitle='Repository comparison of three runs of the same four.yml, and the compile variant',
             intro=('Fields are grouped by who vouches for them. The digest expected from the workflow text is recomputed '
                    'here; the signed identity is the same in all three runs; the subject is not. The runner and image names '
                    'come from GitHub’s job records, not from the attestation.')),
        dict(id='claims', title='GitHub’s claims, carried in the Fulcio certificate',
             subtitle='Extensions 1.3.6.1.4.1.57264.1.* of the leaf certificate, DER-decoded',
             intro=('Fulcio copied these values from the GitHub Actions OIDC token when it issued the certificate. The job cannot '
                    'choose them. None names the artifact or the machine image.')),
        dict(id='cert', title='Fulcio certificate chain',
             subtitle='Leaf from the bundle; intermediate and root from the retained Sigstore trusted root',
             intro=('openssl output, unchanged. The leaf’s key is ephemeral and was generated on the runner; its 10-minute '
                    'validity is checked against the Rekor integration time.')),
        dict(id='bundle', title='Sigstore bundle and Rekor entry',
             subtitle='application/vnd.dev.sigstore.bundle.v0.3+json · as served by the GitHub attestations API',
             intro=('The envelope, the certificate, and the transparency-log evidence. The Rekor body is shown decoded. Rekor '
                    'recorded what the runner submitted and when; it did not see the artifact.')),
    ]
    select = {'statement': '/subject/0/digest/sha256', 'compare': '/signed-differ/subject', 'claims': '/1.3.6.1.4.1.57264.1.11',
              'cert': '/0/Certificate/Data/X509v3 extensions/X509v3 Subject Alternative Name', 'bundle': '/verificationMaterial/tlogEntries/0/integratedTime'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / GitHub Actions and Sigstore',
        'title': 'GitHub Actions provenance · annotated decode',
        'lead': ('A GitHub-hosted-labelled runner booted from our own image signed provenance for answer.txt. The workflow '
                 'writes “4\\n”; the signed subject is sha256(“5\\n”). Every signature, certificate, and log entry verifies. '
                 'GitHub vouches for the repository, workflow, and commit; the digest came from the runner.'),
        'figure': fig,
        'scope': [{'label': 'What this capture shows',
                   'text': ('Runs of 2026-08-20/21 (answer.txt) and 2026-08-23 (compile) in the public test repository '
                            'gh-zktls-tester/capture-test, on organization larger runners booted from custom images. GitHub’s '
                            'own pool and an unmodified custom image both attested the honest digest. The shown substitution (arm B) '
                            'changed a shell function in the image; a second image, arm A (run 32432218550, four24.yml), '
                            'changed the file through a systemd daemon and also attested sha256(“5\\n”). Arm A is not displayed '
                            'because its retained workflow file is four.yml, not the workflow that ran. The compiled hello binaries '
                            'were not retained.')}],
        'routes': [
            {'authority': 'provider', 'label': 'GitHub · OIDC issuer (platform claim)',
             'text': 'token.actions.githubusercontent.com signs the job’s repository, workflow, ref, commit, and runner_environment. Fulcio copies them into the certificate. No manufacturer or hardware root is involved.'},
            {'authority': 'provider', 'label': 'Sigstore · Fulcio CA, Rekor, CT log',
             'text': 'The public-good instance certifies the runner’s ephemeral key and logs the entry. Its keys reach verifiers through TUF. It authenticates who signed and when, not the bytes produced.'},
            {'authority': 'reconstructed', 'label': 'Consumer · expected artifact digest',
             'text': 'For answer.txt the workflow text fixes the output, so the expected digest can be recomputed: sha256(“4\\n”). It does not match. For hello, no reproducible-build reference was established.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'No. The chain ends at the Sigstore root, and the claims come from GitHub’s OIDC issuer. Neither is a chipmaker, and nothing in the bundle is measured by hardware.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Signing needs a GitHub Actions job with id-token: write. The substitution needed a paid plan, organization larger runners, and a custom image. Verification material is public.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes. check.py --crypto runs sigstore-python’s Verifier.verify_dsse on all five bundles against the retained trusted root, with no network. The result is the same for honest and substituted runs.'},
            {'title': '4. Is a service verdict needed per operation?',
             'text': 'Not to verify. Issuance is online: Fulcio certifies each job’s key after checking the OIDC token, and Rekor logs the entry, both at signing time.'},
            {'title': '5. Does the consumer delegate computation?',
             'text': 'gh attestation verify fetches bundles from the GitHub attestations API and the trusted root through TUF. Its checks are recorded from the retained log only. Its --deny-self-hosted-runners flag passed on the substituted binary.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'The leaf is valid for 10 minutes; Rekor’s signed integration time places the signature inside that window. Fulcio and Rekor keys rotate through TUF. The retained trusted root dates from 2026-04-26.'}],
        'commands': ('cd attestation-browsers/github-actions\n'
                     'python3 check.py            # page consistency and re-decoding (cryptography, openssl)\n'
                     'python3 check.py --crypto   # sigstore-python verify_dsse on five bundles, substitution predicates, negative controls'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Job log, baseline run', 'path': check.run_file('32422072114', 'log.txt')},
                  {'label': f'Job log, consumer verification run {VERIFY_RUN}', 'path': check.run_file(VERIFY_RUN, 'log.txt')},
                  {'label': 'Image modification (mkB.yml)', 'path': check.E + 'tools/mkB.yml'},
                  {'label': 'Unchanged experiment verifier (verify.py)', 'path': check.E + 'tools/verify.py'},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"Statement SHA-256 {lib.sha256((HERE / check.STATEMENT).read_bytes())} · Rekor logIndex {entry['logIndex']}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
