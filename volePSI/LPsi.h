// Implementation of the laconic PSI protocol from:
//   "Laconic Private Set-Intersection From Pairings"
//   Aranha, Lin, Orlandi, Simkin (ALOS22), ACM CCS 2022
//
// The functions cp_pbpsi_ask, cp_pbpsi_ans and cp_pbpsi_inth are adapted from
// RELIC (https://github.com/relic-toolkit/relic, commit 9fc7356),
// src/cp/relic_cp_pbpsi.c and demo/psi-client-server/receiver.c.
// Copyright (c) 2022 RELIC Authors. Used under the Apache License 2.0
// (see LICENSE.RELIC).
// Changes: ported from C to C++, and the hash function replaced with the
// random oracle of cryptoTools. In cp_pbpsi_ask, the polynomial coefficients
// are computed with Poly.h instead of bn_lag. The key setup in LPsiBase::init
// follows cp_pbpsi_gen.
#pragma once

#include "volePSI/Defines.h"
#include "volePSI/config.h"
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
        struct LPsiBase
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
            g2_t* S = nullptr;

            LPsiBase();
            ~LPsiBase();

            void init(
                u64 senderSize,
                u64 receiverSize,
                u64 statSecParam,
                block seed,
                u64 numThreads,
                bool benchTrapdoor = false);
        };
    }

    class LPSIReceiver : public details::LPsiBase, public oc::TimerAdapter
    {
    public:
        std::vector<std::array<uint8_t, RLC_FC_BYTES>> mIntersection;

        // benchmark only: precomputed Round 1 (d_0..d_m) used by run()
        const g2_t *mBenchRound1 = nullptr;

        int cp_pbpsi_ask(g2_t *d, bn_t r, const bn_t * inputs);
        int cp_pbpsi_ask_trapdoor(g2_t *d, const bn_t r, const bn_t *inputs);

        int cp_pbpsi_inth(
            g2_t *d, 
            const bn_t *inputs,
            std::vector<uint8_t *> &t, 
            g1_t *u);

        Proto run(bn_t* inputs, Socket &chl);
    };

    class LPSISender : public details::LPsiBase, public oc::TimerAdapter
    {
    public:
        int cp_pbpsi_ans(
            gt_t *t,
            g1_t *u,
            const g2_t &d,
            const bn_t* inputs);

        Proto run(bn_t* inputs, Socket &chl);
    };

} // namespace volePSI
