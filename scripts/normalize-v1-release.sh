#!/usr/bin/env bash
# One-time owner-authorized stable baseline normalization. Preserve old release assets.
set -euo pipefail
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git ls-remote origin refs/heads/main | cut -f1)" = "$GITHUB_SHA"
tag=v1.0.0
old=00683f0207d4865f4e8ce947d911b042a877d45c
archive=archive/v1.0.0-${old:0:12}
test "$(cat VERSION)" = 1.0.0 || exit 0
raw=$(git ls-remote --refs origin "refs/tags/$tag" | cut -f1)
if [[ -z "$raw" ]]; then exit 0; fi
peeled=$(git ls-remote origin "refs/tags/$tag^{}" | cut -f1)
target=${peeled:-$raw}
if [[ "$target" != "$old" ]]; then exit 0; fi
if gh release view "$tag" >/dev/null 2>&1; then
  git fetch origin "refs/tags/$tag"
  existing=$(git ls-remote --refs origin "refs/tags/$archive" | cut -f1)
  if [[ -z "$existing" ]]; then
    git push origin "$old:refs/tags/$archive"
  else
    test "$existing" = "$old"
  fi
  gh release edit "$tag" --tag "$archive" --prerelease --latest=false
  gh release view "$archive" --json tagName --jq .tagName | grep -Fx "$archive"
fi
gh release view "$archive" >/dev/null
test "$(git ls-remote origin refs/heads/main | cut -f1)" = "$GITHUB_SHA"
git push --force-with-lease="refs/tags/$tag:$raw" origin ":refs/tags/$tag"
test -z "$(git ls-remote --refs origin "refs/tags/$tag")"
