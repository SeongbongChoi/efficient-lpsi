#include "Benchmark.h"
#include "volePSI/Paxos.h"
#include "volePSI/Poly.h"
#include "volePSI/G2Utils.h"
#include "cryptoTools/Crypto/PRNG.h"

#include "relic.h"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

using namespace volePSI;
using namespace std::chrono;
using oc::PRNG;

namespace
{

using Clock = high_resolution_clock;

double elapsedMs(Clock::time_point t0, Clock::time_point t1)
{
    return duration<double, std::milli>(t1 - t0).count();
}

std::string fmt(double v)
{
    if (v < 0) return "-";
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(2) << v;
    return ss.str();
}

// Sizes used for Polynomial and Group benchmarks
const std::vector<std::pair<u64, std::string>> kSizes = {
    {1ull << 8,  "2^8" },
    {1ull << 10, "2^10"},
    {1ull << 12, "2^12"},
    {1ull << 14, "2^14"},
    {1ull << 16, "2^16"},
};

// Sizes used for OKVS benchmark (extends to larger sets)
const std::vector<std::pair<u64, std::string>> kOkvsSizes = {
    {1ull << 8,  "2^8" },
    {1ull << 10, "2^10"},
    {1ull << 12, "2^12"},
    {1ull << 14, "2^14"},
    {1ull << 16, "2^16"},
    {1ull << 18, "2^18"},
    {1ull << 20, "2^20"},
};

u64 logN(u64 n) { u64 r = 0; for (u64 t = n; t > 1; t >>= 1) ++r; return r; }

// -------------------------------------------------------
// OKVS helpers
// -------------------------------------------------------

struct OkvsCtx
{
    bn_t*               keys    = nullptr;
    std::vector<RelicG1> values;
    std::vector<RelicG1> p;
    std::vector<RelicG1> decoded;
    Paxos<u32>           paxos;
    u64                  n       = 0;

    OkvsCtx(u64 n_) : values(n_), decoded(n_), n(n_)
    {
        bn_t ord;
        bn_null(ord); bn_new(ord);
        pc_get_ord(ord);

        keys = new bn_t[n];
        for (u64 i = 0; i < n; ++i)
        {
            bn_null(keys[i]); bn_new(keys[i]);
            bn_rand_mod(keys[i], ord);
        }
        bn_free(ord);

        for (auto& v : values) g1_rand(v.value);

        paxos.init(n, 3, 40, PaxosParam::Binary, oc::toBlock(42, 42));
        p.resize(paxos.size());

        // Pre-encode so decode has valid p
        PRNG warmup(oc::toBlock(0, 0));
        paxos.solve<RelicG1>(keys, n, values, p, &warmup);
    }

    ~OkvsCtx()
    {
        for (u64 i = 0; i < n; ++i) bn_free(keys[i]);
        delete[] keys;
    }
};

double okvsEncode(OkvsCtx& ctx, int trials)
{
    auto t0 = Clock::now();
    for (int t = 0; t < trials; ++t)
    {
        PRNG prng(oc::toBlock(t + 1, 0));
        ctx.paxos.solve<RelicG1>(ctx.keys, ctx.n, ctx.values, ctx.p, &prng);
    }
    return elapsedMs(t0, Clock::now()) / trials;
}

double okvsDecode(OkvsCtx& ctx, int trials)
{
    auto t0 = Clock::now();
    for (int t = 0; t < trials; ++t)
        ctx.paxos.decode<RelicG1>(ctx.keys, ctx.n, ctx.decoded, ctx.p);
    return elapsedMs(t0, Clock::now()) / trials;
}

double okvsEpsilon(const OkvsCtx& ctx)
{
    return (double)ctx.paxos.size() / ctx.n;
}

// -------------------------------------------------------
// Polynomial helpers
// -------------------------------------------------------

struct PolyCtx
{
    bn_t* inputs = nullptr;
    bn_t* f      = nullptr;
    bn_t* quot   = nullptr;
    bn_t  q;
    u64   n      = 0;

    PolyCtx(u64 n_) : n(n_)
    {
        bn_null(q); bn_new(q);
        pc_get_ord(q);

        inputs = new bn_t[n];
        for (u64 i = 0; i < n; ++i)
        {
            bn_null(inputs[i]); bn_new(inputs[i]);
            bn_rand_mod(inputs[i], q);
        }

        f = new bn_t[n + 1];
        for (u64 i = 0; i <= n; ++i) { bn_null(f[i]); bn_new(f[i]); }

        quot = new bn_t[n];
        for (u64 i = 0; i < n; ++i) { bn_null(quot[i]); bn_new(quot[i]); }

        // Warmup + pre-compute f for division benchmark
        compute_product_poly(f, inputs, n, q);
    }

    ~PolyCtx()
    {
        for (u64 i = 0; i <= n; ++i) bn_free(f[i]);
        for (u64 i = 0; i < n; ++i) { bn_free(inputs[i]); bn_free(quot[i]); }
        delete[] f; delete[] inputs; delete[] quot;
        bn_free(q);
    }
};

double polyInterp(PolyCtx& ctx, int trials)
{
    auto t0 = Clock::now();
    for (int t = 0; t < trials; ++t)
        compute_product_poly(ctx.f, ctx.inputs, ctx.n, ctx.q);
    return elapsedMs(t0, Clock::now()) / trials;
}

double polyDiv(PolyCtx& ctx, int trials)
{
    // Ensure f is freshly computed before timing
    compute_product_poly(ctx.f, ctx.inputs, ctx.n, ctx.q);

    // Warmup
    for (u64 i = 0; i < ctx.n; ++i)
        poly_divide_linear(ctx.quot, ctx.f, ctx.n, ctx.inputs[i], ctx.q);

    auto t0 = Clock::now();
    for (int t = 0; t < trials; ++t)
        for (u64 i = 0; i < ctx.n; ++i)
            poly_divide_linear(ctx.quot, ctx.f, ctx.n, ctx.inputs[i], ctx.q);
    return elapsedMs(t0, Clock::now()) / trials;
}

} // namespace

// -------------------------------------------------------
// Public benchmark functions
// -------------------------------------------------------

// `-nn N` selects a single target size 2^N (not a max for sweep) -- we run
// and report exactly that one row.  `kOkvsSizes` / `kSizes` are no longer
// consulted here.

void benchmarkOkvs(const oc::CLP& cmd)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    const int trials = cmd.getOr("trials", 10);
    const u64 nn     = cmd.getOr("nn", 20);
    const u64 n      = 1ull << nn;
    const int W = 14;

    std::ostringstream lbl; lbl << "2^" << nn;

    std::cout << "\n[OKVS]  key=bn_t, value=G1, Binary dense  (trials=" << trials << ")\n";
    std::cout << std::string(4 * W, '-') << "\n";
    std::cout << std::left
              << std::setw(6) << "n"
              << std::setw(W) << "Encode(ms)"
              << std::setw(W) << "Decode(ms)"
              << std::setw(W) << "epsilon"
              << "\n";
    std::cout << std::string(4 * W, '-') << "\n";

    std::cout << std::left << std::setw(6) << lbl.str();
    OkvsCtx ctx(n);
    std::cout << std::setw(W) << fmt(okvsEncode(ctx, trials))
              << std::setw(W) << fmt(okvsDecode(ctx, trials))
              << std::setw(W) << fmt(okvsEpsilon(ctx))
              << "\n";
    std::cout << std::string(4 * W, '-') << "\n";
    core_clean();
}

void benchmarkPoly(const oc::CLP& cmd)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    const int trials = cmd.getOr("trials", 10);
    const u64 nn     = cmd.getOr("nn", 12);
    const u64 n      = 1ull << nn;
    const int W = 16;

    std::ostringstream lbl; lbl << "2^" << nn;

    std::cout << "\n[Polynomial]  (trials=" << trials << ")\n";
    std::cout << std::string(3 * W, '-') << "\n";
    std::cout << std::left
              << std::setw(6) << "n"
              << std::setw(W) << "Interp(ms)"
              << std::setw(W) << "nDivisions(ms)"
              << "\n";
    std::cout << std::string(3 * W, '-') << "\n";

    std::cout << std::left << std::setw(6) << lbl.str();
    PolyCtx ctx(n);
    std::cout << std::setw(W) << fmt(polyInterp(ctx, trials))
              << std::setw(W) << fmt(polyDiv(ctx, trials))
              << "\n";
    std::cout << std::string(3 * W, '-') << "\n";
    core_clean();
}

void benchmarkGroup(const oc::CLP& cmd)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    const int trials = cmd.getOr("trials", 10);
    const u64 nn     = cmd.getOr("nn", 12);
    const u64 n      = 1ull << nn;
    const int W = 16;

    std::ostringstream lbl; lbl << "2^" << nn;

    std::cout << "\n[Group]  (trials=" << trials << ")\n";
    std::cout << std::string(3 * W, '-') << "\n";
    std::cout << std::left
              << std::setw(6)  << "n"
              << std::setw(W)  << "Pairing(ms)"
              << std::setw(W)  << "G2-MulSim(ms)"
              << "\n";
    std::cout << std::string(3 * W, '-') << "\n";

    std::cout << std::left << std::setw(6) << lbl.str();

    // Prepare G1, G2 elements and scalars
    std::vector<g1_t> g1s(n);
    std::vector<g2_t> g2s(n);
    std::vector<bn_t> scalars(n);

    bn_t ord;
    bn_null(ord); bn_new(ord);
    pc_get_ord(ord);

    for (u64 i = 0; i < n; ++i)
    {
        g1_null(g1s[i]); g1_new(g1s[i]); g1_rand(g1s[i]);
        g2_null(g2s[i]); g2_new(g2s[i]); g2_rand(g2s[i]);
        bn_null(scalars[i]); bn_new(scalars[i]);
        bn_rand_mod(scalars[i], ord);
    }
    bn_free(ord);

    gt_t gt;
    gt_null(gt); gt_new(gt);

    // Benchmark: n pairings
    {
        auto t0 = Clock::now();
        for (int t = 0; t < trials; ++t)
            for (u64 i = 0; i < n; ++i)
                pc_map(gt, g1s[i], g2s[i]);
        double ms = elapsedMs(t0, Clock::now()) / trials;
        std::cout << std::setw(W) << fmt(ms);
    }

    // Benchmark: G2 simultaneous multi-scalar multiplication
    {
        g2_t result;
        g2_null(result); g2_new(result);

        auto t0 = Clock::now();
        for (int t = 0; t < trials; ++t)
            g2_mul_sim_lot_safe(result, g2s.data(), scalars.data(), n);
        double ms = elapsedMs(t0, Clock::now()) / trials;
        std::cout << std::setw(W) << fmt(ms);

        g2_free(result);
    }
    std::cout << "\n";

    gt_free(gt);
    for (u64 i = 0; i < n; ++i)
    {
        g1_free(g1s[i]);
        g2_free(g2s[i]);
        bn_free(scalars[i]);
    }

    std::cout << std::string(3 * W, '-') << "\n";
    core_clean();
}

void benchmarkMicro(const oc::CLP& cmd)
{
    bool all = !cmd.isSet("okvs") && !cmd.isSet("poly") && !cmd.isSet("group");

    if (all || cmd.isSet("okvs"))  benchmarkOkvs(cmd);
    if (all || cmd.isSet("poly"))  benchmarkPoly(cmd);
    if (all || cmd.isSet("group")) benchmarkGroup(cmd);
}
