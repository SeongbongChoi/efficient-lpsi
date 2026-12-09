#pragma once
// -senders-k mode of the socket perf tests: one Round 1, then k senders with
// fresh random sets, each running the full protocol against that Round 1.

#include "volePSI/PairingDefines.h"
#include "cryptoTools/Common/CLP.h"
#include "cryptoTools/Common/Timer.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "cryptoTools/Crypto/RandomOracle.h"
#include "SocketPair.h"

#include <boost/asio.hpp>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>

namespace
{
    enum class PerfKind { Sh = 1, Mal = 2, Alos = 3 };

    struct PerfBnVec
    {
        std::vector<bn_t> v;
        PerfBnVec(volePSI::u64 n) : v(n)
        {
            for (auto &x : v) { bn_null(x); bn_new(x); }
        }
        ~PerfBnVec()
        {
            for (auto &x : v) bn_free(x);
        }
    };

    struct PerfG2Vec
    {
        std::vector<g2_t> v;
        PerfG2Vec(volePSI::u64 n) : v(n)
        {
            for (auto &x : v) { g2_null(x); g2_new(x); }
        }
        ~PerfG2Vec()
        {
            for (auto &x : v) g2_free(x);
        }
    };

    // uniform elements of Z_q from a PRNG seeded with seed
    inline void perfRandomSet(PerfBnVec &x, oc::block seed)
    {
        bn_t q;
        bn_null(q); bn_new(q);
        pc_get_ord(q);
        oc::PRNG prng(seed);
        std::array<uint8_t, volePSI::BN_SIZE> b;
        for (auto &e : x.v)
        {
            prng.get(b.data(), b.size());
            bn_read_bin(e, b.data(), b.size());
            bn_mod(e, e, q);
        }
        bn_free(q);
    }

    inline double perfInterval(const oc::Timer &t, const std::string &suffix)
    {
        auto prev = t.mTimes.begin();
        for (auto it = t.mTimes.begin(); it != t.mTimes.end(); prev = it++)
        {
            const auto &name = it->second;
            if (name.size() >= suffix.size() &&
                name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0)
                return std::chrono::duration<double>(it->first - prev->first).count();
        }
        throw std::runtime_error("no time point " + suffix);
    }

    // W[j+1]^(s - y_j) = W[0] (and W[m+1]^s = W[0] for MELPsi) on a few j
    inline void perfCheckRound1(PerfKind kind, const PerfG2Vec &W, const PerfBnVec &y, const bn_t s)
    {
        volePSI::u64 m = y.v.size();
        bn_t q, d;
        g2_t t;
        bn_null(q); bn_new(q); bn_null(d); bn_new(d);
        g2_null(t); g2_new(t);
        pc_get_ord(q);
        bool ok = !g2_is_infty(W.v[0]);
        for (volePSI::u64 j : {volePSI::u64(0), m / 3, (2 * m) / 3, m - 1})
        {
            bn_sub(d, s, y.v[j]);
            bn_mod(d, d, q);
            g2_mul(t, W.v[j + 1], d);
            ok = ok && g2_cmp(t, W.v[0]) == RLC_EQ;
        }
        if (kind == PerfKind::Mal)
        {
            g2_mul(t, W.v[m + 1], s);
            ok = ok && g2_cmp(t, W.v[0]) == RLC_EQ;
        }
        bn_free(q); bn_free(d); g2_free(t);
        if (!ok)
            throw std::runtime_error("Round 1 check failed");
    }

    template <PerfKind Kind, typename Receiver, typename Sender>
    void perfSendersK(const oc::CLP &cmd, const char *name)
    {
        using volePSI::u64;
        const u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 12));
        const u64 m = cmd.getOr("m", 1ull << cmd.getOr("mm", 12));
        const u64 k = cmd.get<u64>("senders-k");
        const bool trap = cmd.isSet("trapdoor");
        const u64 seed = cmd.isSet("seed") ? cmd.get<u64>("seed")
                                           : (u64)oc::sysRandomSeed().get<std::uint64_t>()[0];
        const u64 ySeed = cmd.getOr<u64>("yseed", 1);
        const u64 count = m + (Kind == PerfKind::Mal ? 2 : 1);

        std::cout << "\n" << name << " Performance Test (senders-k):\n";
        std::cout << "Trapdoor: " << (trap ? "yes" : "no") << "\n";
        std::cout << "Senders k: " << k << ", seed: " << seed << ", receiver set seed: " << ySeed << std::endl;

        // receiver set from -yseed
        PerfBnVec y(m);
        perfRandomSet(y, oc::toBlock(ySeed, m));

        PerfG2Vec W(count);
        {
            Receiver R0;
            R0.init(n, m, 40, oc::toBlock(42, 42), 1, trap);
            bn_t r, q;
            bn_null(r); bn_new(r); bn_null(q); bn_new(q);
            pc_get_ord(q);
            int rc;
            if (trap)
            {
                do { bn_rand_mod(r, q); } while (bn_is_zero(r));
                if constexpr (Kind == PerfKind::Mal)
                    rc = R0.cp_pbpsi_ask_trapdoor(W.v.data(), W.v[m + 1], r, y.v.data());
                else
                    rc = R0.cp_pbpsi_ask_trapdoor(W.v.data(), r, y.v.data());
            }
            else
            {
                if constexpr (Kind == PerfKind::Mal)
                    rc = R0.cp_pbpsi_ask(W.v.data(), W.v[m + 1], r, y.v.data());
                else
                    rc = R0.cp_pbpsi_ask(W.v.data(), r, y.v.data());
            }
            bn_free(r); bn_free(q);
            if (rc != RLC_OK)
                throw std::runtime_error("Round 1 failed");
            perfCheckRound1(Kind, W, y, R0.s);
            std::cout << "Round 1: " << (trap ? "trapdoor" : "honest") << " (checked)" << std::endl;
        }

        boost::asio::io_context ioc;
        auto work_guard = boost::asio::make_work_guard(ioc);
        std::exception_ptr iosException;
        std::thread iosThread([&]() {
            if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
            {
                iosException = std::make_exception_ptr(std::runtime_error("RELIC init in IO thread failed"));
                return;
            }
            ioc.run();
            core_clean();
        });

        auto sockets = makeSocketPair(ioc, cmd.getOr<unsigned>("port", 1212));

        // payload: msg_1 and msg_2 without the 1-byte sync and socket framing
        const u64 payloadR = (Kind == PerfKind::Mal ? 2 : 1) * volePSI::G2_SIZE;
        double cumRetrieve = 0;
        for (u64 j = 0; j < k; j++)
        {
            PerfBnVec x(n);
            perfRandomSet(x, oc::toBlock(seed, j));

            Receiver R;
            Sender S;
            R.init(n, m, 40, oc::toBlock(42, j), 1, true);
            S.init(n, m, 40, oc::toBlock(42, j), 1, true);
            R.mBenchRound1 = W.v.data();

            oc::Timer rt, st;
            R.setTimer(rt);
            S.setTimer(st);
            u64 bS0 = sockets[1].bytesSent(), bR0 = sockets[0].bytesSent();

            std::cout << "START sender " << j + 1 << std::endl;
            auto result = macoro::sync_wait(macoro::when_all_ready(
                R.run(y.v.data(), sockets[0]),
                S.run(x.v.data(), sockets[1])));
            std::get<0>(result).result();
            std::get<1>(result).result();

            double sender = perfInterval(st, "::Second Round");
            double retrieve = perfInterval(rt, "::Intersection Retrieve");
            cumRetrieve += retrieve;
            u64 payloadS;
            if constexpr (Kind == PerfKind::Alos)
                payloadS = n * (volePSI::DIGEST_SIZE + volePSI::G1_SIZE);
            else
                payloadS = n * volePSI::DIGEST_SIZE + S.mOkvsSize * volePSI::G1_SIZE;

            // CSV,perf,proto,n,m,sender_idx,seed,sender_s,retrieve_s,cum_retrieve_s,payloadS,payloadR,bytesS,bytesR,inter
            std::cout << std::setprecision(9) << "CSV,perf," << name << "," << n << "," << m << "," << j + 1 << ","
                      << seed << "," << sender << "," << retrieve << "," << cumRetrieve << ","
                      << payloadS << "," << payloadR << "," << sockets[1].bytesSent() - bS0 << ","
                      << sockets[0].bytesSent() - bR0 << "," << R.mIntersection.size() << std::endl;
        }

        work_guard.reset();
        iosThread.join();
        if (iosException)
            std::rethrow_exception(iosException);

        std::cout << "Total retrieval over " << k << " senders: " << cumRetrieve << " s" << std::endl;
    }
}
