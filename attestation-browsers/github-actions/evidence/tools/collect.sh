#!/usr/bin/env bash
# Collect every artifact for one run into evidence/<run-id>/.
set -euo pipefail
REPO=gh-zktls-tester/capture-test
RUN=${1:?usage: collect.sh <run-id>}
D=evidence/$RUN
mkdir -p "$D"

gh api "repos/$REPO/actions/runs/$RUN" > "$D/run.json"
gh api "repos/$REPO/actions/runs/$RUN/jobs" > "$D/jobs.json"
gh run view "$RUN" --repo "$REPO" --log > "$D/log.txt" 2>/dev/null || true

SHA=$(jq -r .head_sha "$D/run.json")
gh api "repos/$REPO/contents/.github/workflows/four.yml?ref=$SHA" --jq .content | base64 -d > "$D/workflow-at-attested-commit.yml"

for DIGEST in 7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d \
              f0b5c2c2211c8d67ed15e75e656c7862d086e9245420892a7de62cd9ec582a06; do
  gh api "repos/$REPO/attestations/sha256:$DIGEST" > "$D/att-$DIGEST.json" 2>/dev/null || true
  jq -e '.attestations | length > 0' "$D/att-$DIGEST.json" >/dev/null 2>&1 || rm -f "$D/att-$DIGEST.json"
done

jq -r '.jobs[0] | "runner=\(.runner_name) group=\(.runner_group_id) name=\(.runner_group_name) concl=\(.conclusion)"' "$D/jobs.json"
echo "head_sha=$SHA"
ls "$D"
