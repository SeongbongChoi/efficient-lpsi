// Malicious variant (Figure 2) of:
//   "Pairing-Based Laconic Private Set Intersection with Linear-Time Intersection Retrieval"
//
// The function cp_pbpsi_ask and the key setup in MELPsiBase::init are adapted
// from RELIC (https://github.com/relic-toolkit/relic, commit 9fc7356),
// src/cp/relic_cp_pbpsi.c (cp_pbpsi_ask, cp_pbpsi_gen).
// Copyright (c) 2022 RELIC Authors. Used under the Apache License 2.0
// (see LICENSE.RELIC).
// Changes: ported from C to C++. In cp_pbpsi_ask, the polynomial coefficients
// are computed with Poly.h instead of bn_lag, and r is sampled nonzero. The
// additional element Q0 of the malicious protocol is also computed.
#pragma once

#include "volePSI/Defines.h"
#include "volePSI/config.h"
#include "volePSI/Paxos.h"
#include "volePSI/PairingDefines.h"

#include "cryptoTools/Crypto/PRNG.h"
#include "cryptoTools/Network/Channel.h"
#include "cryptoTools/Common/Timer.h"
#include "cryptoTools/Crypto/RandomOracle.h"

#include <vector>

namespace volePSI
{
    namespace details
    {
        struct MELPsiBase
        {
            u64 mSenderSize = 0;
            u64 mReceiverSize = 0;
            u64 mSsp = 0;

            u64 mNumThreads = 0;
            oc::PRNG mPrng;

            bool mSetup = false;

            // benchmark only: Round 1 from the trapdoor s, S_1.. not generated.
            bool mBenchTrapdoor = false;

            bn_t s;
            g1_t SS;
            // S[j] = g_2^{s^j} for j = 0..m+1
            g2_t* S = nullptr;

            Paxos<u32> mOkvsPaxos;
            u64 mOkvsSize = 0;
            std::vector<RelicG1> mOkvsData;

            MELPsiBase();
            ~MELPsiBase();

            void init(
                u64 senderSize,
                u64 receiverSize,
                u64 statSecParam,
                block seed,
                u64 numThreads,
                bool benchTrapdoor = false);
        };
    }

    class MELPSIReceiver : public details::MELPsiBase, public oc::TimerAdapter
    {
    public:
        std::vector<std::array<uint8_t, RLC_FC_BYTES>> mIntersection;

        // benchmark only: precomputed Round 1 (Q, Q_1..Q_m, Q_0) used by run().
        const g2_t *mBenchRound1 = nullptr;

        // Q[0] = Q, Q[k+1] = Q_k for k = 0..m-1.
        int cp_pbpsi_ask(g2_t *Q, g2_t Q0, bn_t r, const bn_t *inputs);
        int cp_pbpsi_ask_trapdoor(g2_t *Q, g2_t Q0, const bn_t r, const bn_t *inputs);
        int cp_pbpsi_inth_okvs(
            const g2_t *Q,
            const bn_t *inputs,
            std::vector<uint8_t *> &T);

        Proto run(bn_t *inputs, Socket &chl);
    };

    class MELPSISender : public details::MELPsiBase, public oc::TimerAdapter
    {
    public:
        bool cp_pbpsi_check(const g2_t &Q, const g2_t &Q0);
        int cp_pbpsi_ans_okvs(
            std::vector<uint8_t *> &T,
            const g2_t &Q,
            const bn_t *inputs);

        Proto run(bn_t *inputs, Socket &chl);
    };

} // namespace volePSI
