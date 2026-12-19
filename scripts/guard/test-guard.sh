#!/bin/sh
# Tests for scripts/guard/check.sh and scripts/git-hooks/pre-push.
# Builds throwaway repositories in a temporary directory.

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
check="$here/check.sh"
hook="$root/scripts/git-hooks/pre-push"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
failed=0

expect() {
    # expect <0|1> <description> <command...>
    want=$1
    desc=$2
    shift 2
    "$@" >"$tmp/out" 2>&1
    got=$?
    [ "$got" -ne 0 ] && got=1
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1))
        echo "ok   - $desc"
    else
        failed=$((failed + 1))
        echo "FAIL - $desc (exit $got, wanted $want)"
        sed 's/^/       /' "$tmp/out"
    fi
}

NAME="Test User"
EMAIL="test@example.com"

new_repo() {
    rm -rf "$tmp/repo"
    git init -q -b main "$tmp/repo"
    git -C "$tmp/repo" config user.name "$NAME"
    git -C "$tmp/repo" config user.email "$EMAIL"
    git -C "$tmp/repo" config commit.gpgsign false
    echo base > "$tmp/repo/file.txt"
    git -C "$tmp/repo" add file.txt
    git -C "$tmp/repo" commit -q -m "Base"
    git -C "$tmp/repo" tag base
}

commit_with() {
    # commit_with <message> [extra env assignments...]
    msg=$1
    shift
    echo "$msg" >> "$tmp/repo/file.txt"
    git -C "$tmp/repo" add file.txt
    env "$@" git -C "$tmp/repo" commit -q -m "$msg"
}

run_check() {
    (cd "$tmp/repo" && sh "$check" commits "$NAME" "$EMAIL" base..HEAD)
}

# --- identity and messages ---------------------------------------------------
new_repo
commit_with "Add parser"
expect 0 "clean commit passes" run_check

new_repo
commit_with "Add parser" GIT_AUTHOR_NAME=Other GIT_AUTHOR_EMAIL=other@example.com
expect 1 "wrong author fails" run_check

new_repo
commit_with "Add parser" GIT_COMMITTER_NAME=Other GIT_COMMITTER_EMAIL=other@example.com
expect 1 "wrong committer fails" run_check

new_repo
commit_with "Add parser" GIT_COMMITTER_NAME=GitHub GIT_COMMITTER_EMAIL=noreply@github.com
expect 1 "web-flow committer fails by default" run_check
expect 0 "web-flow committer passes when allowed" env GUARD_ALLOW_GITHUB_COMMITTER=1 sh -c "cd '$tmp/repo' && sh '$check' commits '$NAME' '$EMAIL' base..HEAD"

new_repo
commit_with "test user" GIT_AUTHOR_NAME="test user"
expect 0 "name compared without case" run_check

new_repo
commit_with "Add parser

Co-Authored-By: Someone <someone@example.com>"
expect 1 "co-authored-by trailer fails" run_check

new_repo
commit_with "Tweak output (Generated with a tool)"
expect 1 "generated-with line fails" run_check

for word in Claude CODEX antigravity Gemini ChatGPT Copilot; do
    new_repo
    commit_with "Refactor with $word help"
    expect 1 "blocked word '$word' in message fails" run_check
done

# --- denylist ----------------------------------------------------------------
printf '# comment\n\n  secretword  \n' > "$tmp/deny"

new_repo
commit_with "Mention SecretWord here"
expect 0 "denied term ignored without denylist" run_check
expect 1 "denied term in message fails" env GUARD_DENYLIST_FILE="$tmp/deny" sh -c "cd '$tmp/repo' && sh '$check' commits '$NAME' '$EMAIL' base..HEAD"

new_repo
echo "a secretword line" > "$tmp/repo/notes.txt"
git -C "$tmp/repo" add notes.txt
git -C "$tmp/repo" commit -q -m "Add notes"
expect 1 "denied term in added lines fails" env GUARD_DENYLIST_FILE="$tmp/deny" sh -c "cd '$tmp/repo' && sh '$check' commits '$NAME' '$EMAIL' base..HEAD"

new_repo
echo x > "$tmp/repo/secretword.txt"
git -C "$tmp/repo" add secretword.txt
git -C "$tmp/repo" commit -q -m "Add file"
expect 1 "denied term in a file path fails" env GUARD_DENYLIST_FILE="$tmp/deny" sh -c "cd '$tmp/repo' && sh '$check' commits '$NAME' '$EMAIL' base..HEAD"

if env GUARD_DENYLIST_FILE="$tmp/deny" sh -c "cd '$tmp/repo' && sh '$check' commits '$NAME' '$EMAIL' base..HEAD" 2>&1 | grep -qi secretword; then
    failed=$((failed + 1)); echo "FAIL - output must not show the denied term"
else
    pass=$((pass + 1)); echo "ok   - output does not show the denied term"
fi

# --- text --------------------------------------------------------------------
expect 0 "clean branch name passes" sh -c "printf '0.1.0\n' | sh '$check' text branch"
expect 1 "branch name with a blocked word fails" sh -c "printf 'claude/fix\n' | sh '$check' text branch"

# --- pre-push hook -----------------------------------------------------------
new_repo
mkdir -p "$tmp/repo/scripts/guard" "$tmp/repo/scripts/git-hooks"
cp "$check" "$tmp/repo/scripts/guard/check.sh"
cp "$hook" "$tmp/repo/scripts/git-hooks/pre-push"
git -C "$tmp/repo" add scripts
git -C "$tmp/repo" commit -q -m "Add hooks"
git init -q --bare "$tmp/remote.git"
git -C "$tmp/repo" remote add origin "$tmp/remote.git"
git -C "$tmp/repo" config core.hooksPath scripts/git-hooks
chmod +x "$tmp/repo/scripts/git-hooks/pre-push"

expect 0 "hook allows a clean push" env XDG_CONFIG_HOME="$tmp/xdg" \
    git -C "$tmp/repo" push -q origin main

commit_with "Fix with Claude"
expect 1 "hook refuses a commit naming a blocked word" env XDG_CONFIG_HOME="$tmp/xdg" \
    git -C "$tmp/repo" push -q origin main
git -C "$tmp/repo" reset -q --hard HEAD~1

commit_with "Fix" GIT_AUTHOR_NAME=Other GIT_AUTHOR_EMAIL=other@example.com
expect 1 "hook refuses another author" env XDG_CONFIG_HOME="$tmp/xdg" \
    git -C "$tmp/repo" push -q origin main
git -C "$tmp/repo" reset -q --hard HEAD~1

git -C "$tmp/repo" checkout -q -b claude/try
expect 1 "hook refuses a blocked branch name" env XDG_CONFIG_HOME="$tmp/xdg" \
    git -C "$tmp/repo" push -q origin claude/try
git -C "$tmp/repo" checkout -q main

mkdir -p "$tmp/xdg/git-guard"
cp "$tmp/deny" "$tmp/xdg/git-guard/denylist"
commit_with "Note about secretword"
expect 1 "hook refuses a denied term from the local denylist" env XDG_CONFIG_HOME="$tmp/xdg" \
    git -C "$tmp/repo" push -q origin main

echo
echo "passed: $pass, failed: $failed"
[ "$failed" -eq 0 ]
