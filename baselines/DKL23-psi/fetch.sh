#!/usr/bin/env bash
# Clones the upstream laconic encryption code into ./upstream at a pinned commit.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPSTREAM_URL="${UPSTREAM_URL:-https://github.com/ahmadrezarahimi/laconic-encryption.git}"
UPSTREAM_COMMIT="3c82d0e52ad7895094f60fab3bb47b12fcd8d527"

if [ ! -d "$HERE/upstream/.git" ]; then
    git clone "$UPSTREAM_URL" "$HERE/upstream"
fi
git -C "$HERE/upstream" checkout --quiet "$UPSTREAM_COMMIT"
echo "upstream at $(git -C "$HERE/upstream" rev-parse HEAD)"
