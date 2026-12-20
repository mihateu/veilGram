#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
UPSTREAM_URL="https://github.com/DrKLO/Telegram.git"

cd "${REPO_ROOT}"

if [ -n "$(git status --porcelain)" ]; then
    echo "Error: working tree is not clean. Commit or stash your changes before updating from upstream." >&2
    exit 1
fi

if ! git remote get-url upstream >/dev/null 2>&1; then
    echo "[update-upstream] Adding upstream remote: ${UPSTREAM_URL}"
    git remote add upstream "${UPSTREAM_URL}"
fi

if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
    echo "[update-upstream] Shallow clone detected; unshallowing before rebase..."
    git fetch --unshallow upstream master || git fetch --depth=1000 upstream master
else
    echo "[update-upstream] Fetching upstream/master..."
    git fetch upstream master
fi

CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
echo "[update-upstream] Rebasing '${CURRENT_BRANCH}' onto upstream/master..."
if ! git rebase upstream/master; then
    echo "Error: rebase conflict detected. Resolve conflicts, run 'git rebase --continue' (or 'git rebase --abort'), then re-run python3 tools/verify_project_integrity.py." >&2
    exit 1
fi

echo "[update-upstream] Syncing git submodules..."
git submodule sync --recursive
git submodule update --init --recursive

echo "[update-upstream] Running project integrity & security verifier..."
python3 tools/verify_project_integrity.py

echo "[update-upstream] Upstream rebase and verification succeeded."
