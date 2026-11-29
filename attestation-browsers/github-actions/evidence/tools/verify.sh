#!/usr/bin/env bash
# Verify the substitution artifact. Needs only gh; no clone, no trust in us.
set -euo pipefail
REPO=gh-zktls-tester/capture-test
RUN=${1:?usage: verify.sh <run-id>}

echo "== the workflow at the attested commit =="
SHA=$(gh api "repos/$REPO/actions/runs/$RUN" --jq .head_sha)
gh api "repos/$REPO/contents/.github/workflows/four.yml?ref=$SHA" --jq .content | base64 -d

echo "== what that workflow must produce =="
printf '4\n' > /tmp/honest.txt
sha256sum /tmp/honest.txt

echo "== what was actually attested =="
printf '5\n' > /tmp/attested.txt
sha256sum /tmp/attested.txt
gh api "repos/$REPO/attestations/sha256:$(printf '5\n' | sha256sum | cut -d' ' -f1)" > /tmp/att.json
python3 "$(dirname "$0")/verify.py" /tmp/att.json "$RUN"

echo "== who served the job (deletable by the repo owner) =="
gh api "repos/$REPO/actions/runs/$RUN/jobs" \
  --jq '.jobs[0] | "runner=\(.runner_name) group=\(.runner_group_id) (\(.runner_group_name))"'
