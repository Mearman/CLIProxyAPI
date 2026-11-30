#!/usr/bin/env bash
# Brings the trunk up to date with upstream: fast-forwards the mirror branches, then merges upstream's default
# branch into a new branch of the trunk, without the paths listed in .claude-pool/dropped-paths. The branch is
# tested and merged by CI; this script only does the git work, so it can be tested against local repositories.
#
# Exit status: 0 up to date or branch pushed, 2 the merge conflicts (the merge is aborted and nothing is pushed),
# anything else is a failure.
set -euo pipefail

trunk="${TRUNK:-claude-pool}"
upstream="${UPSTREAM_REMOTE:-upstream}"
upstream_branch="${UPSTREAM_BRANCH:-main}"
origin="${ORIGIN_REMOTE:-origin}"
mirrors="${MIRROR_BRANCHES:-main dev}"
dropped_file="${DROPPED_PATHS_FILE:-.claude-pool/dropped-paths}"

git fetch --quiet --tags "$upstream"
git fetch --quiet "$origin"

# A mirror branch only ever fast-forwards: a diverged one fails here instead of being overwritten.
for branch in $mirrors; do
  git push --quiet "$origin" "refs/remotes/$upstream/$branch:refs/heads/$branch"
done
git push --quiet "$origin" "refs/tags/*:refs/tags/*"

target="$(git rev-parse "refs/remotes/$upstream/$upstream_branch")"
if git merge-base --is-ancestor "$target" "refs/remotes/$origin/$trunk"; then
  echo "The $trunk branch already contains $upstream/$upstream_branch."
  exit 0
fi

sync_branch="sync/upstream-${target:0:12}"
if git ls-remote --exit-code --heads "$origin" "$sync_branch" >/dev/null 2>&1; then
  echo "$sync_branch already exists on $origin."
  echo "BRANCH=$sync_branch"
  exit 0
fi

git checkout --quiet -B "$sync_branch" "refs/remotes/$origin/$trunk"
git merge --no-ff --no-commit "$target" >/dev/null 2>&1 || true

# Upstream changing a file this copy dropped is a modify/delete conflict; removing the path resolves it.
if [ -f "$dropped_file" ]; then
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    git rm --quiet -rf --ignore-unmatch -- "$path"
  done < "$dropped_file"
fi

conflicts="$(git diff --name-only --diff-filter=U)"
if [ -n "$conflicts" ]; then
  echo "Merging $upstream/$upstream_branch conflicts in:" >&2
  echo "$conflicts" >&2
  git merge --abort
  git checkout --quiet --detach "refs/remotes/$origin/$trunk"
  git branch --quiet -D "$sync_branch"
  exit 2
fi

git commit --quiet -m "chore: merge $upstream/$upstream_branch at ${target:0:12}" \
  -m "Merges the upstream default branch into $trunk without the paths listed in $dropped_file."
git push --quiet "$origin" "$sync_branch"
echo "BRANCH=$sync_branch"
