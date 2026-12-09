#!/usr/bin/env bash
# Fetches upstream, adds the PSI layer and the benchmark, applies the patch,
# builds, and runs the benchmark on one thread. Arguments go to psibench.
#
#   ./run.sh -logn 2,4,6 -trials 3
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UP="$HERE/upstream"

"$HERE/fetch.sh"

mkdir -p "$UP/psi" "$UP/cmd/psibench"
cp "$HERE/psi/psi.go" "$UP/psi/psi.go"
cp "$HERE/cmd/psibench/main.go" "$UP/cmd/psibench/main.go"

if git -C "$UP" apply --reverse --check "$HERE/patches/LE_upd.patch" 2>/dev/null; then
    echo "patch already applied"
else
    git -C "$UP" apply "$HERE/patches/LE_upd.patch"
fi

(cd "$UP" && go build -o "$HERE/psibench" ./cmd/psibench)

GOMAXPROCS=1 "$HERE/psibench" "$@"
