#!/bin/sh
# Pull request check, run by .github/workflows/commit-guard.yml.
#
# Usage: ci-check.sh <path to check.sh> <path of the checked-out pull request>
#
# Environment (set by the workflow):
#   ALLOWED_AUTHOR_NAME, ALLOWED_AUTHOR_EMAIL   repository variables (required)
#   DENYLIST                                    repository secret (optional)
#   BASE_SHA, HEAD_SHA, HEAD_REF, PR_TITLE, PR_BODY

set -u

check=$1
cd "$2" || exit 1

status=0

if [ -z "${ALLOWED_AUTHOR_NAME:-}" ] || [ -z "${ALLOWED_AUTHOR_EMAIL:-}" ]; then
    echo "::error::Repository variables ALLOWED_AUTHOR_NAME and ALLOWED_AUTHOR_EMAIL are not set."
    exit 1
fi

if [ -n "${DENYLIST:-}" ]; then
    GUARD_DENYLIST_FILE=$(mktemp)
    trap 'rm -f "$GUARD_DENYLIST_FILE"' EXIT
    chmod 600 "$GUARD_DENYLIST_FILE"
    printf '%s\n' "$DENYLIST" > "$GUARD_DENYLIST_FILE"
    export GUARD_DENYLIST_FILE
else
    echo "::warning::Secret DENYLIST is not set or not available to this run; denied-term checks skipped."
fi

GUARD_ALLOW_GITHUB_COMMITTER=1
export GUARD_ALLOW_GITHUB_COMMITTER

echo "Checking commits ${BASE_SHA}..${HEAD_SHA}"
if ! sh "$check" commits "$ALLOWED_AUTHOR_NAME" "$ALLOWED_AUTHOR_EMAIL" "${BASE_SHA}..${HEAD_SHA}"; then
    status=1
fi

printf '%s\n' "${HEAD_REF:-}" | sh "$check" text "branch name" || status=1
printf '%s\n' "${PR_TITLE:-}" | sh "$check" text "pull request title" || status=1
printf '%s\n' "${PR_BODY:-}" | sh "$check" text "pull request body" || status=1

if [ "$status" -ne 0 ]; then
    echo "::error::Commit guard found problems; see the lines above."
fi
exit "$status"
