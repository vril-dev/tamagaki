#!/bin/sh
# Enables the versioned git hooks in scripts/git-hooks for this clone.
set -eu
top=$(git rev-parse --show-toplevel)
chmod +x "$top/scripts/git-hooks/"* "$top/scripts/guard/"*.sh
git -C "$top" config core.hooksPath scripts/git-hooks
echo "hooks enabled: core.hooksPath = $(git -C "$top" config --get core.hooksPath)"
echo "identity checked on push: $(git -C "$top" config --get guard.name || git -C "$top" config --get user.name) <$(git -C "$top" config --get guard.email || git -C "$top" config --get user.email)>"
