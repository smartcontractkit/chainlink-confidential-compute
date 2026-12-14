#!/usr/bin/env bash
# Verifies the pull request description contains the staging-validation
# sections with content.
#
# The body is read from the first argument (a file), else $PR_BODY, else stdin.
# The CI workflow passes it as $PR_BODY; locally, pipe `gh pr view --json body
# -q .body` in.
#
# Usage: check-staging-validation.sh [FILE]
set -euo pipefail

required=("Change" "Validation steps" "Success criteria" "Edge cases and risks")

if [ "$#" -ge 1 ]; then
  body="$(cat "$1")"
elif [ -n "${PR_BODY:-}" ]; then
  body="$PR_BODY"
else
  body="$(cat)"
fi

# Strip HTML comments and CRs once, so section detection works on the content
# GitHub renders.
clean="$(printf '%s\n' "$body" | tr -d '\r' | perl -0777 -pe 's/<!--.*?-->//gs')"

has_section() {
  printf '%s\n' "$clean" | awk -v h="$1" '
    $0 ~ "^##[ \t]+" h "[ \t]*$" { found = 1 }
    END { exit found ? 0 : 1 }
  '
}

# Prints the body of "## <heading>" with blank lines removed.
section_body() {
  printf '%s\n' "$clean" | awk -v h="$1" '
    $0 ~ "^##[ \t]+" h "[ \t]*$" { on = 1; next }
    on && /^## / { exit }
    on && NF { print }
  '
}

failed=0
for h in "${required[@]}"; do
  if ! has_section "$h"; then
    echo "::error::The PR description is missing the '## ${h}' section."
    failed=1
  elif [ -z "$(section_body "$h")" ]; then
    echo "::error::The PR description's '## ${h}' section is empty."
    failed=1
  fi
done

if [ "$failed" -ne 0 ]; then
  echo "Add the sections to the PR description; copy staging-validation/TEMPLATE.md."
  echo "Docs/CI/test-only PRs can use the 'no-staging-validation' label."
  exit 1
fi
echo "OK staging validation sections present in the PR description."
