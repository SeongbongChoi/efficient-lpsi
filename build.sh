#!/usr/bin/env bash
# Builds RELIC (BLS12-381) from a pinned commit into out/install/linux, where
# the CMake build (python3 build.py) picks it up.
#
# Usage: ./build.sh [options] [target...]
#   targets : deps (default: relic + verify) | relic | verify | clean
#   -j N    : parallel jobs (default: nproc)
#   -f      : force rebuild even if the install stamp is up to date
#   -v      : stream build output instead of writing it to out/log/
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$ROOT/out"
SRC_DIR="$OUT/src"
DEPS_DIR="$OUT/deps"
PREFIX="$OUT/install/linux"   # = VOLEPSI_THIRDPARTY_DIR, shared with libOTe
LOG_DIR="$OUT/log"
STAMP_DIR="$PREFIX/.stamps"

RELIC_REPO="https://github.com/relic-toolkit/relic.git"
RELIC_COMMIT="9fc7356e3c304ec3b0f2f5c34c8ff4a12bac3783"

# RELIC configuration.
RELIC_FLAGS=(
    -DCMAKE_BUILD_TYPE=Release
    -DARCH=X64
    -DWSIZE=64
    -DRAND=UDEV
    -DSHLIB=off
    -DSTLIB=on
    -DSTBIN=off
    -DTIMER=HREAL
    -DCHECK=off
    -DVERBS=off
    -DARITH=x64-asm-6l
    -DFP_PRIME=381
    -DFP_PMERS=off
    -DFP_QNRES=on
    -DBN_PRECI=3072
    -DMULTI=PTHREAD
    -DCURVE=B12-381
    "-DFP_METHD=INTEG;INTEG;INTEG;MONTY;LOWER;LOWER;SLIDE"
    "-DFPX_METHD=INTEG;INTEG;LAZYR"
    "-DEP_METHD=PROJC;JACOB;LWNAF;COMBS;INTER"
    "-DEP2_METHD=PROJC;JACOB;LWNAF;COMBS;INTER"
    "-DPP_METHD=LAZYR;OATEP"
    -DWITH_BN=on
    -DWITH_DV=on
    -DWITH_FP=on
    -DWITH_FPX=on
    -DWITH_EP=on
    -DWITH_EPX=on
    -DWITH_EP2=on
    -DWITH_PP=on
    -DWITH_PC=on
    -DWITH_MD=on
    -DWITH_FB=on
)

JOBS="$(nproc)"
FORCE=0
VERBOSE=0
TARGETS=()

usage() { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        -j)        JOBS="$2"; shift 2 ;;
        -j*)       JOBS="${1#-j}"; shift ;;
        -f)        FORCE=1; shift ;;
        -v)        VERBOSE=1; shift ;;
        -h|--help) usage ;;
        -*)        echo "unknown option: $1" >&2; usage 1 ;;
        *)         TARGETS+=("$1"); shift ;;
    esac
done
[[ ${#TARGETS[@]} -eq 0 ]] && TARGETS=(deps)

info() { printf '\033[1;34m[%s]\033[0m %s\n' "$1" "$2"; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

run() {
    local name="$1"; shift
    if [[ $VERBOSE -eq 1 ]]; then
        "$@"
        return
    fi
    local log="$LOG_DIR/$name.log"
    if ! "$@" >>"$log" 2>&1; then
        tail -n 30 "$log" >&2
        die "$name failed (full log: $log)"
    fi
}

fetch() {
    local name="$1" repo="$2" ref="$3" commit="$4"
    local dir="$SRC_DIR/$name"
    if [[ -d "$dir/.git" ]] && [[ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" == "$commit" ]]; then
        return
    fi
    info "$name" "fetching ${ref} (${commit:0:12})"
    rm -rf "$dir"
    mkdir -p "$dir"
    run "$name" git -C "$dir" init -q
    run "$name" git -C "$dir" fetch -q --depth 1 "$repo" "$ref"
    run "$name" git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
    local got
    got="$(git -C "$dir" rev-parse HEAD)"
    [[ "$got" == "$commit" ]] || die "$name: expected $commit, got $got"
}

stamp_of() { printf '%s\n' "$@" | sha256sum | cut -d' ' -f1; }

up_to_date() {
    local name="$1" stamp="$2"
    [[ $FORCE -eq 0 && -f "$STAMP_DIR/$name" && "$(cat "$STAMP_DIR/$name")" == "$stamp" ]]
}

remove_relic_install() {
    rm -rf "$PREFIX/include/relic" "$PREFIX"/lib/librelic* "$PREFIX/cmake/relic-config.cmake" "$STAMP_DIR/relic"
}

build_relic() {
    local stamp
    stamp="$(stamp_of "$RELIC_COMMIT" "${RELIC_FLAGS[@]}")"
    if up_to_date relic "$stamp"; then
        info relic "up to date (${RELIC_COMMIT:0:12})"
        return
    fi
    : >"$LOG_DIR/relic.log"
    fetch relic "$RELIC_REPO" "$RELIC_COMMIT" "$RELIC_COMMIT"

    local bdir="$DEPS_DIR/relic"
    rm -rf "$bdir"
    remove_relic_install
    info relic "configuring"
    run relic cmake -S "$SRC_DIR/relic" -B "$bdir" \
        -DCMAKE_INSTALL_PREFIX="$PREFIX" "${RELIC_FLAGS[@]}"
    info relic "building (-j$JOBS)"
    run relic cmake --build "$bdir" -j "$JOBS"
    run relic cmake --install "$bdir"

    [[ -f "$PREFIX/lib/librelic_s.a" && -f "$PREFIX/include/relic/relic.h" ]] \
        || die "relic: install incomplete"
    echo "$stamp" >"$STAMP_DIR/relic"
    info relic "installed -> $PREFIX"
}

verify() {
    local src="$DEPS_DIR/smoke_test.c" exe="$DEPS_DIR/smoke_test"
    info verify "building smoke test"
    : >"$LOG_DIR/verify.log"
    cat >"$src" <<'EOF'
#include <stdio.h>
#include <string.h>

#include <relic/relic.h>

#define CHECK(cond, what)                                   \
    do {                                                    \
        if (!(cond)) {                                      \
            fprintf(stderr, "FAIL: %s\n", what);            \
            return 1;                                       \
        }                                                   \
        printf("  ok  %s\n", what);                         \
    } while (0)

static int test_relic(void) {
    bn_t a, b, n, k;
    g1_t p, p2;
    g2_t q, q2;
    gt_t e1, e2, e3;
    uint8_t buf[12 * RLC_PC_BYTES + 1];

    bn_null(a); bn_null(b); bn_null(n); bn_null(k);
    g1_null(p); g1_null(p2); g2_null(q); g2_null(q2);
    gt_null(e1); gt_null(e2); gt_null(e3);

    {
        bn_new(a); bn_new(b); bn_new(n); bn_new(k);
        g1_new(p); g1_new(p2); g2_new(q); g2_new(q2);
        gt_new(e1); gt_new(e2); gt_new(e3);

        pc_get_ord(n);
        bn_rand_mod(a, n);
        bn_rand_mod(b, n);

        /* sizes must match volePSI/PairingDefines.h */
        g1_rand(p);
        int len = g1_size_bin(p, 1);
        CHECK(len == RLC_PC_BYTES + 1, "|G1| == G1_SIZE");
        g1_write_bin(buf, len, p, 1);
        g1_read_bin(p2, buf, len);
        CHECK(g1_cmp(p, p2) == RLC_EQ, "G1 serialize round-trip");
        printf("        |G1| = %d bytes (compressed)\n", len);

        g2_rand(q);
        len = g2_size_bin(q, 1);
        CHECK(len == 2 * RLC_PC_BYTES + 1, "|G2| == G2_SIZE");
        g2_write_bin(buf, len, q, 1);
        g2_read_bin(q2, buf, len);
        CHECK(g2_cmp(q, q2) == RLC_EQ, "G2 serialize round-trip");
        printf("        |G2| = %d bytes (compressed)\n", len);

        g1_mul(p2, p, a);
        g2_mul(q2, q, b);
        pc_map(e1, p2, q2);
        pc_map(e2, p, q);
        bn_mul(k, a, b);
        bn_mod(k, k, n);
        gt_exp(e3, e2, k);
        CHECK(gt_cmp(e1, e3) == RLC_EQ, "pairing bilinearity");
        CHECK(gt_is_unity(e2) == 0, "pairing non-degeneracy");

        len = gt_size_bin(e1, 0);
        CHECK(len == 12 * RLC_PC_BYTES, "|GT| == GT_SIZE");
        gt_write_bin(buf, len, e1, 0);
        gt_read_bin(e2, buf, len);
        CHECK(gt_cmp(e1, e2) == RLC_EQ, "GT serialize round-trip");
        printf("        |GT| = %d bytes\n", len);

        const uint8_t msg[] = "efficient-lpsi";
        g1_map(p, msg, sizeof(msg));
        g1_map(p2, msg, sizeof(msg));
        CHECK(g1_cmp(p, p2) == RLC_EQ && g1_is_valid(p), "G1 hash-to-curve");
    }
    bn_free(a); bn_free(b); bn_free(n); bn_free(k);
    g1_free(p); g1_free(p2); g2_free(q); g2_free(q2);
    gt_free(e1); gt_free(e2); gt_free(e3);
    return 0;
}

int main(void) {
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK) {
        fprintf(stderr, "FAIL: RELIC init\n");
        return 1;
    }
    printf("RELIC (security level %d bits)\n", pc_param_level());
    int rc = test_relic();
    core_clean();
    return rc;
}
EOF
    run verify cc -O2 -I"$PREFIX/include" "$src" \
        "$PREFIX/lib/librelic_s.a" -lgmp -lpthread -o "$exe"
    "$exe" || die "smoke test failed (source kept at $src)"
    rm -f "$src" "$exe"
}

for t in "${TARGETS[@]}"; do
    case "$t" in
        clean)
            # out/ also holds libOTe and the main build, so only drop RELIC.
            info clean "removing RELIC from $OUT"
            rm -rf "$SRC_DIR/relic" "$DEPS_DIR" "$LOG_DIR"
            remove_relic_install
            continue ;;
        deps|relic|verify) ;;
        *) die "unknown target: $t" ;;
    esac
    mkdir -p "$SRC_DIR" "$DEPS_DIR" "$PREFIX" "$LOG_DIR" "$STAMP_DIR"
    case "$t" in
        deps)   build_relic; verify ;;
        relic)  build_relic ;;
        verify) verify ;;
    esac
done
