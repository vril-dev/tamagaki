#!/bin/sh
# Commit and text checks shared by the pre-push hook and the pull request check.
#
#   check.sh commits <name> <email> <rev-list arguments...>
#       Every listed commit must have the given author and committer, and its
#       message must not contain a blocked pattern or a denied term. With a
#       denylist, the files and added lines of each commit are checked too.
#   check.sh text <label>
#       Checks text read from standard input (a branch name, a PR title, ...).
#
# Environment:
#   GUARD_DENYLIST_FILE           optional file, one term per line, "#" comments.
#                                 Matches are reported without the term itself.
#   GUARD_ALLOW_GITHUB_COMMITTER  "1" lets GitHub's web flow be the committer
#                                 (for example the "Update branch" button) when
#                                 the author is the expected identity.
#
# Exit status: 0 when clean, 1 when something was found, 2 on usage errors.

set -u

# Words that must never appear in commit messages, PR text or branch names.
# Matched case-insensitively as an extended regular expression.
BLOCKED_PATTERN='claude|codex|antigravity|gemini|anthropic|openai|chatgpt|copilot|co-authored-by|generated with'

found=0
deny_clean=''

fail() {
    printf 'guard: %s\n' "$*" >&2
    found=1
}

lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

prepare_denylist() {
    [ -n "${GUARD_DENYLIST_FILE:-}" ] || return 0
    if [ ! -r "$GUARD_DENYLIST_FILE" ]; then
        printf 'guard: denylist file is not readable, skipping denied-term checks\n' >&2
        return 0
    fi
    deny_clean=$(mktemp) || exit 2
    trap 'rm -f "$deny_clean"' EXIT
    # Drop comments, blank lines and surrounding spaces.
    sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$GUARD_DENYLIST_FILE" \
        | grep -v -e '^#' -e '^$' > "$deny_clean"
    if [ ! -s "$deny_clean" ]; then
        rm -f "$deny_clean"
        deny_clean=''
    fi
}

# has_blocked <text>: true when the text matches the blocked pattern.
has_blocked() {
    printf '%s\n' "$1" | grep -Eiq -- "$BLOCKED_PATTERN"
}

# has_denied: true when standard input contains a denied term.
has_denied() {
    [ -n "$deny_clean" ] || return 1
    grep -Fiq -f "$deny_clean"
}

check_person() {
    # check_person <commit> <role> <name> <email>
    if [ "$(lower "$4")" != "$(lower "$expected_email")" ] || \
       [ "$(lower "$3")" != "$(lower "$expected_name")" ]; then
        fail "commit $1: $2 is \"$3 <$4>\", expected \"$expected_name <$expected_email>\""
    fi
}

check_commits() {
    expected_name=$1
    expected_email=$2
    shift 2
    if [ -z "$expected_name" ] || [ -z "$expected_email" ]; then
        fail "expected identity is empty"
        return
    fi
    commits=$(git rev-list "$@") || { fail "git rev-list failed"; return; }
    for c in $commits; do
        short=$(git rev-parse --short "$c")
        an=$(git log -1 --format='%an' "$c")
        ae=$(git log -1 --format='%ae' "$c")
        cn=$(git log -1 --format='%cn' "$c")
        ce=$(git log -1 --format='%ce' "$c")
        check_person "$short" author "$an" "$ae"
        if [ "${GUARD_ALLOW_GITHUB_COMMITTER:-0}" = 1 ] && \
           [ "$(lower "$ce")" = "noreply@github.com" ]; then
            :
        else
            check_person "$short" committer "$cn" "$ce"
        fi
        if has_blocked "$an $ae $cn $ce"; then
            fail "commit $short: author or committer contains a blocked word"
        fi
        msg=$(git log -1 --format='%B' "$c")
        if has_blocked "$msg"; then
            fail "commit $short: message contains a blocked word or trailer"
        fi
        if [ -n "$deny_clean" ]; then
            if printf '%s\n' "$msg" | has_denied; then
                fail "commit $short: message contains a denied term"
            fi
            if git diff-tree -r --root -m --first-parent --name-only --no-commit-id "$c" | has_denied; then
                fail "commit $short: a file path contains a denied term"
            fi
            if git diff-tree -r --root -m --first-parent -p -U0 --no-color --no-commit-id "$c" \
                | grep -e '^+' | grep -v -e '^+++ ' | has_denied; then
                fail "commit $short: added lines contain a denied term"
            fi
        fi
    done
}

check_text() {
    label=$1
    text=$(cat)
    if has_blocked "$text"; then
        fail "$label contains a blocked word or trailer"
    fi
    if [ -n "$deny_clean" ] && printf '%s\n' "$text" | has_denied; then
        fail "$label contains a denied term"
    fi
}

[ $# -ge 1 ] || { echo "usage: check.sh commits|text ..." >&2; exit 2; }
mode=$1
shift
prepare_denylist
case "$mode" in
    commits)
        [ $# -ge 3 ] || { echo "usage: check.sh commits <name> <email> <rev-list args...>" >&2; exit 2; }
        check_commits "$@"
        ;;
    text)
        [ $# -eq 1 ] || { echo "usage: check.sh text <label>" >&2; exit 2; }
        check_text "$1"
        ;;
    *)
        echo "usage: check.sh commits|text ..." >&2
        exit 2
        ;;
esac
exit "$found"
