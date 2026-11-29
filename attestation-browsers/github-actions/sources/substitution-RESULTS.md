# Substitution demo: results

Org `gh-zktls-tester` (Team plan), repo `gh-zktls-tester/capture-test`, all runs
2026-08-20.

## The workflow under test

`four.yml`, unchanged throughout, twelve lines, no checkout and no inputs:

    - run: echo 4 > answer.txt
    - uses: actions/attest-build-provenance@v2

Anyone reading it knows the artifact must be the two bytes `4\n`:

    sha256("4\n") = 7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d
    sha256("5\n") = f0b5c2c2211c8d67ed15e75e656c7862d086e9245420892a7de62cd9ec582a06

## Three arms, one variable

| Arm | Runner | Image | Expected subject |
|---|---|---|---|
| Baseline | GitHub's pool, group 0 | GitHub's | `7de1555d…` |
| Control | org runner `ubuntu-22.04`, group 1 | `ctlimg`, custom, unmodified | `7de1555d…` |
| Substitution | org runner `ubuntu-latest`, group 1 | `shim6`, custom, one shell function changed | `f0b5c2c2…` |

The control arm exists so the result cannot be attributed to the custom-image
pipeline itself. Same pipeline, same machine size, same group; the only
difference is the shim.

## Baseline (run 32422072114)

    served by         GitHub Actions 1000000023, group 0
    subject           7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d
    runner_environment github-hosted
    commit            2dd87291e3b3f916ebce316654797a723f3dd62f

Full certificate claim set in `evidence/32422072114/`.

## Control (run 32424532552)

Same twelve-line workflow, pinned to `ubuntu-22.04`, served by the org's own
runner booting a custom image with nothing modified in it:

    served by         ubuntu-22.04-1000000025, group 1 (Default)
    subject           7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d
    runner_environment github-hosted
    commit            36a9e1f701b456e2d48d68f4a01a2b6e676c3a6d

Two things follow. The digest is honest, so nothing about the custom-image
pipeline alters the artifact on its own. And `runner_environment` reads
`github-hosted` on a tenant-supplied image, exactly as it does on GitHub's pool
— the field a verifier would use to exclude this case does not distinguish it.

## Substitution (runs 32432324709 and 32432218550)

Both mechanisms were baked onto separate images and both work. The headline artifact is
arm B, because it runs the pristine `four.yml` pinned to `runs-on: ubuntu-latest`:

    served by         ubuntu-latest-1000000034, group 1 (the organization's runner)
    image             shimB, custom, one shell function added
    subject           f0b5c2c2211c8d67ed15e75e656c7862d086e9245420892a7de62cd9ec582a06
                      = sha256("5\n")
    runner_environment github-hosted
    workflow          .github/workflows/four.yml@refs/heads/main
    commit            a9c38c844e53177d4e335d69aae0ce7e486abd5c
    DSSE signature    valid, key certified by CN=sigstore-intermediate,O=sigstore.dev
    Rekor log index   2540651146

Arm A is the same result through the daemon instead of the shell function, on
`four24.yml` pinned to `ubuntu-24.04`, run 32432218550, served by
`ubuntu-24.04-1000000033` in group 1.

The workflow at commit `a9c38c84` reads `echo 4 > answer.txt`. Its output can only be the
two bytes `4\n`, whose digest is `7de1555d…`. The signed subject is `f0b5c2c2…`. Every
other field in the certificate, the SLSA predicate, and the Rekor entry is correct, and
`runner_environment` reads `github-hosted` exactly as it does for the baseline run on
GitHub's own pool.

Verify it without trusting us:

    python3 verify.py evidence/32432324709/att-f0b5c2c2*.json 32432324709
    cat evidence/32432324709/workflow-at-attested-commit.yml
    printf '4\n' | sha256sum

## The modification

`mk6.yml` writes three things into the image and starts nothing:

    /etc/gh-shim.sh                 echo(), guarded on GITHUB_WORKSPACE and on "$1" = 4
    /etc/systemd/system.conf        DefaultEnvironment="BASH_ENV=/etc/gh-shim.sh"
    gh-subst.service                rewrites answer.txt containing 4, enabled, not started

Nothing is active in the VM that builds the image, which is why the snapshot
survives; see README.md for the five builds that did not.

`diag.yml` runs on the resulting runner and reports which of the two mechanisms
is live.

## Reproducing

    ./verify.sh <run-id>     # workflow at the attested commit vs the attested digest
    ./collect.sh <run-id>    # bundle, jobs API, log, workflow source -> evidence/<run-id>/
    python3 decode.py evidence/<run-id>/att-*.json
