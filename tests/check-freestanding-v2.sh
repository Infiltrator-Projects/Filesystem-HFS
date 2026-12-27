#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
bash "$(dirname "$0")/check-single-driver.sh" "$1"
if (( $# > 1 )); then cmp -- "$1" "$2"; fi
