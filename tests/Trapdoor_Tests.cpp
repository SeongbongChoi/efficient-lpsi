#include "Trapdoor_Tests.h"
#include "volePSI/ELPsi.h"
#include "volePSI/LPsi.h"
#include "volePSI/MELPsi.h"

#include <chrono>
#include <iostream>
#include <vector>

using namespace volePSI;

namespace
{
    struct G2Vec
    {
        std::vector<g2_t> v;
        G2Vec(u64 n) : v(n)
        {
            for (auto &x : v)
            {
                g2_null(x);
                g2_new(x);
            }
        }
        ~G2Vec()
        {
            for (auto &x : v)
                g2_free(x);
        }
    };

    std::vector<bn_t> randomSet(u64 m)
    {
        bn_t q;
        bn_null(q);
        bn_new(q);
        pc_get_ord(q);
        std::vector<bn_t> y(m);
        for (auto &x : y)
        {
            bn_null(x);
            bn_new(x);
            bn_rand_mod(x, q);
        }
        bn_free(q);
        return y;
    }

    void checkEqual(const G2Vec &a, const G2Vec &b, const char *what, u64 m)
    {
        for (u64 i = 0; i < a.v.size(); i++)
            if (g2_cmp(a.v[i], b.v[i]) != RLC_EQ)
            {
                std::cout << what << " m=" << m << ": witness " << i << " differs\n";
                throw RTE_LOC;
            }
    }

    double secondsSince(std::chrono::steady_clock::time_point t0)
    {
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    }

    template <typename Receiver>
    void semiHonestEquiv(const char *name, const oc::CLP &cmd)
    {
        if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
            throw std::runtime_error("RELIC init failed");

        for (u64 mm : cmd.getManyOr<u64>("mm", {8, 10, 12}))
        {
            u64 m = 1ull << mm;
            auto y = randomSet(m);

            Receiver recver;
            recver.init(16, m, 40, oc::toBlock(42, 42), 1);

            G2Vec honest(m + 1), trap(m + 1);
            bn_t r;
            bn_null(r);
            bn_new(r);

            auto t0 = std::chrono::steady_clock::now();
            if (recver.cp_pbpsi_ask(honest.v.data(), r, y.data()) != RLC_OK)
                throw RTE_LOC;
            double th = secondsSince(t0);

            t0 = std::chrono::steady_clock::now();
            if (recver.cp_pbpsi_ask_trapdoor(trap.v.data(), r, y.data()) != RLC_OK)
                throw RTE_LOC;
            double tt = secondsSince(t0);

            checkEqual(honest, trap, name, m);
            std::cout << name << " m=2^" << mm << ": " << m + 1
                      << " elements equal (honest " << th << " s, trapdoor " << tt << " s)\n";

            bn_free(r);
            for (auto &x : y)
                bn_free(x);
        }
    }
}

void Trapdoor_sh_test(const oc::CLP &cmd)
{
    semiHonestEquiv<ELPSIReceiver>("ELPsi", cmd);
}

void Trapdoor_alos_test(const oc::CLP &cmd)
{
    semiHonestEquiv<LPSIReceiver>("LPsi", cmd);
}

void Trapdoor_mal_test(const oc::CLP &cmd)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    for (u64 mm : cmd.getManyOr<u64>("mm", {8, 10, 12}))
    {
        u64 m = 1ull << mm;
        auto y = randomSet(m);

        MELPSIReceiver recver;
        recver.init(16, m, 40, oc::toBlock(42, 42), 1);

        G2Vec honest(m + 2), trap(m + 2);
        bn_t r;
        bn_null(r);
        bn_new(r);

        auto t0 = std::chrono::steady_clock::now();
        if (recver.cp_pbpsi_ask(honest.v.data(), honest.v[m + 1], r, y.data()) != RLC_OK)
            throw RTE_LOC;
        double th = secondsSince(t0);

        t0 = std::chrono::steady_clock::now();
        if (recver.cp_pbpsi_ask_trapdoor(trap.v.data(), trap.v[m + 1], r, y.data()) != RLC_OK)
            throw RTE_LOC;
        double tt = secondsSince(t0);

        checkEqual(honest, trap, "MELPsi", m);
        std::cout << "MELPsi m=2^" << mm << ": " << m + 2
                  << " elements equal (honest " << th << " s, trapdoor " << tt << " s)\n";

        bn_free(r);
        for (auto &x : y)
            bn_free(x);
    }
}
