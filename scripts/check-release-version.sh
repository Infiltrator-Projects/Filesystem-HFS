#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# A new Latest tag must also outrank every older Debian release.
set -euo pipefail
version=$(cat VERSION)
[[ $version =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] || { echo 'Invalid VERSION' >&2; exit 1; }
refs=$(git ls-remote --tags --refs origin 'refs/tags/v*')
while read -r _ ref; do
    [[ $ref =~ ^refs/tags/v([0-9]+[.][0-9]+[.][0-9]+)$ ]] || continue
    previous=${BASH_REMATCH[1]}
    # The existing release step handles exact-tag reruns without replacing assets.
    [[ $previous == "$version" ]] && continue
    dpkg --compare-versions "$version" gt "$previous" || {
        echo "VERSION $version must be newer than published $previous" >&2
        exit 1
    }
done <<< "$refs"
