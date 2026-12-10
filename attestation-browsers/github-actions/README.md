# GitHub Actions provenance (companion)

`index.html` shows the build provenance that `actions/attest-build-provenance@v2`
signed on 2026-08-21 for `answer.txt` in run 32432324709 of the public
repository `gh-zktls-tester/capture-test`. The workflow at the attested commit
runs `echo 4 > answer.txt`, so the file should hold the two bytes `4\n`. The job
ran on an organization larger runner labelled `ubuntu-latest` and booted from a
custom image, `shimB`, whose shell replaced `echo 4` with `5`. The signed
subject is `sha256("5\n")`.

Below the paper's "Three further interfaces" figure (GitHub panel outlined)
come the in-toto statement from the DSSE payload, a comparison with the
baseline run on GitHub's pool and a control run on an unmodified custom image,
GitHub's claims from the Fulcio certificate extensions, the certificate chain
as `openssl` prints it, and the Sigstore bundle with its Rekor entry.

Two parts of the signed object have different standing. The certificate's
extensions come from GitHub's OIDC token; the job cannot choose them. The
statement, including its subject digest and the SLSA predicate, was written on
the runner and signed with a key the runner generated. Fulcio and Rekor
authenticate which workflow signed and when. Nothing in the path measured the
artifact, and no manufacturer appears in it.

## Sample

| Run | Role |
| --- | --- |
| 32422072114 | baseline, GitHub's own runner pool |
| 32424532552 | control, unmodified custom image |
| 32432324709 | substituted (arm B, image `shimB`), the primary object |
| 32432218550 | substituted (arm A, a systemd daemon in the image rewrote answer.txt; subject sha256("5\n")), not displayed; see the naming notes |
| 32667660392 | compile variant, control |
| 32670271551 | compile variant, substituted |
| 32670426653 | consumer verification (`gh attestation verify` on GitHub's pool; log only) |

Repository `gh-zktls-tester/capture-test` (public), organization on the GitHub
Team plan. Dates: 2026-08-20/21 (answer.txt), 2026-08-23 (compile).

## Files

All origins are in the experiment's `tasks/substitution-demo/` working directory
unless stated.

| Path | Origin |
| --- | --- |
| `evidence/bundles/run-<run>.sigstore.json` | the `bundle` member of the matching entry in `evidence/<run>/att-*.json` or `compile-evidence/attestation-{control,substituted}.json` (`gh api repos/<repo>/attestations/sha256:<digest>` listings), re-serialized with `json.dumps(indent=2, ensure_ascii=False)`; key order and every string unchanged |
| `evidence/runs/<run>/{jobs.json,log.txt}` | `evidence/<run>/` and `compile-evidence/{jobs,log}-<run>.*` |
| `evidence/runs/{32422072114,32432324709}/workflow-at-attested-commit.yml` | `evidence/<run>/` |
| `evidence/runs/compile/hello.c-at-attested-commit.c` | `compile-evidence/` |
| `evidence/tools/{decode.py,verify.py,verify.sh,collect.sh,mkB.yml}` | experiment scripts, unchanged |
| `evidence/trust/trusted_root.json` | sigstore-python TUF cache (`tuf-repo-cdn.sigstore.dev`), SHA-256 6494e21e… |
| `evidence/trust/targets.json` | sigstore-python TUF metadata, SHA-256 6a697f7f… |
| `evidence/statements/run-32432324709.intoto.json` | derived: base64-decoded `dsseEnvelope.payload` of the substituted bundle |
| `evidence/certs/*.pem` | derived: PEM of the bundle leaf `rawBytes` and of the open-ended Fulcio CA chain in `trusted_root.json` |

`sources/` holds hash-pinned sigstore-python code, Sigstore protobuf specs,
experiment notes and log excerpts (`sources.json` gives origin, URL and
revision). `decoded/` holds the decoder output the page displays. `decode.py`
is a repository decoder, not a GitHub or Sigstore tool.

Naming notes: `collect.sh` always fetched `.github/workflows/four.yml`. The
control run 32424532552 ran `four22.yml` and the sibling arm A 32432218550 ran
`four24.yml`, so their `workflow-at-attested-commit.yml` files hold `four.yml`,
not the workflow that ran. Those two files are not included, and arm A is left
out of the comparison. `hello.c` was retained at 16b7c64c (the substituted
compile run); the control compile run was dispatched at e000132d.

Excluded: the attestation listing files themselves (each entry's `bundle_url`
carries an expired Azure SAS query string; only the `bundle` member is kept and
`check.py` rejects any signed storage URL here), `run.json` files (actor and
repository metadata), the separate `faucet-evidence/` and `cloak-evidence/`
experiments, and the compiled `hello` binaries (never retained).

## Checks

```sh
python3 check.py            # needs cryptography and openssl
python3 check.py --crypto   # also needs sigstore==4.2.0; no network
```

The baseline checks the page against its files (embedded model, figure,
decoder-output and evidence hashes, annotation paths, pinned source excerpts),
re-decodes the statement, claims, bundle and comparison into the displayed
trees, confirms the statement is the DSSE payload and the PEMs equal the bundle
and trusted-root certificates, reruns `openssl` on the chain, and compares
`trusted_root.json` with the hash listed in `targets.json`.

`--crypto` executes:

- sigstore-python 4.2.0 `Verifier.verify_dsse` on all five bundles against the
  retained trusted root, with each run's workflow identity (no TUF refresh);
- the unchanged experiment `verify.py` on the substituted bundle;
- the expected subject recomputed from the workflow text (`echo 4` writes
  `"4\n"`); baseline and control subjects equal it, the substituted subject is
  `sha256("5\n")`;
- the runner-written predicate fields (builder.id, runner_environment,
  gitCommit, invocationId, repository) against certificate extensions .9 .11
  .13 .21 .12;
- acceptance of the substituted run by the repository/workflow identity policy
  and by a commit policy with the attested commit.

Negative controls (each must be rejected): subject digest edited in the
statement, DSSE signature byte, leaf public-key byte, trusted root without the
current Fulcio CA, trusted root without the Rekor key, Rekor signed entry
timestamp byte, Rekor inclusion-proof hash, the control run's Rekor entry
spliced in, an identity policy expecting `build.yml`, a commit policy
expecting the baseline commit, the honest bytes as the consumer's file,
the reconstructed reference against the substituted subject, and `verify.py`
on a flipped signature byte.

Build-time only: none; the listing-to-bundle extraction happened when the
evidence was selected. Source-level only: `gh attestation verify` behaviour
(retained log of run 32670426653 only).

Not checked: `gh attestation verify` itself (not available offline); TUF
signatures on `targets.json`/`root.json` (only the `trusted_root.json` hash is
compared); the GitHub OIDC token signature and JWKS (Fulcio consumed the token;
it is not in the bundle); the `actions/attest` and `attest-build-provenance`
source (pinned by SHA in the job log); a rebuild of the `hello` binaries; and
revocation (10-minute certificates, no CRL). The cached TUF timestamp had
expired on 2026-09-08; the trusted root dates from 2026-04-26.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
