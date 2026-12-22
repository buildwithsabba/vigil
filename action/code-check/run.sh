#!/usr/bin/env bash
# The scan step of action.yml. Exit codes go to the "exit" output; the last step applies them.
set -uo pipefail

sarif="${RUNNER_TEMP}/vigil-code-check.sarif"
args=("$CC_PATH" --min-confidence "$CC_MIN_CONF")

# Everything, for the Security tab.
vigil code-check "${args[@]}" --format sarif --output "$sarif"
code=$?
if [ "$code" != "0" ]; then echo "exit=$code" >> "$GITHUB_OUTPUT"; exit 0; fi
echo "sarif=$sarif" >> "$GITHUB_OUTPUT"

# What can fail the job.
if [ -f "$CC_PATH/.vigil/code-check-baseline.json" ]; then args+=(--new-only); fi
if [ -n "${CC_BASE:-}" ]; then
  # checkout fetches one commit: get the one this pull request starts from
  if git -C "$CC_PATH" cat-file -e "${CC_BASE}^{commit}" 2>/dev/null ||
     git -C "$CC_PATH" fetch --quiet --no-tags --depth=1 origin "$CC_BASE"; then
    args+=(--new-since "$CC_BASE")
  else
    echo "::notice::Vigil could not fetch the base commit, so earlier problems count too."
  fi
fi
vigil code-check "${args[@]}" --format github
vigil code-check "${args[@]}" --format md --output "$GITHUB_STEP_SUMMARY" --fail-on "$CC_FAIL_ON"
echo "exit=$?" >> "$GITHUB_OUTPUT"
