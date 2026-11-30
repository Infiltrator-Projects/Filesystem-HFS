#!/usr/bin/env bash
# Owner-authorized one-time normalization of the historical 1.0.0 release.
# Current source must be qualified before invoking this script. No branch is rewritten.
set -euo pipefail
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(git ls-remote origin refs/heads/main | cut -f1)" = "$GITHUB_SHA"
test "$(cat VERSION)" = 1.0.0 || exit 0
tag=v1.0.0
old=c8e8d4bd28ba7133f592607e7bcc13a6eba5aadc
raw=$(git ls-remote --refs origin "refs/tags/$tag" | cut -f1)
if [[ -z "$raw" ]]; then exit 0; fi
peeled=$(git ls-remote origin "refs/tags/$tag^{}" | cut -f1)
target=${peeled:-$raw}
if [[ "$target" == "$GITHUB_SHA" ]]; then exit 0; fi
if [[ "$target" != "$old" ]]; then
  echo "Refusing to replace unexpected v1.0.0 commit $target" >&2
  exit 1
fi
# The old commit remains in main history. GitHub Actions cannot create an archival
# tag at the old workflow revision; preserve the higher historical releases instead.
test "$(git ls-remote origin refs/heads/main | cut -f1)" = "$GITHUB_SHA"
if gh release view "$tag" >/dev/null 2>&1; then
  gh release delete "$tag" --yes
fi
git push --force-with-lease="refs/tags/$tag:$raw" origin ":refs/tags/$tag"
test -z "$(git ls-remote --refs origin "refs/tags/$tag")"
