// The functions cp_pbpsi_ask, cp_pbpsi_ans and cp_pbpsi_inth are adapted from
// RELIC (https://github.com/relic-toolkit/relic, commit 9fc7356),
// src/cp/relic_cp_pbpsi.c and demo/psi-client-server/receiver.c.
// Copyright (c) 2022 RELIC Authors. Used under the Apache License 2.0
// (see LICENSE.RELIC).
// Changes: ported from C to C++, and the hash function replaced with the
// random oracle of cryptoTools. In cp_pbpsi_ask, the polynomial coefficients
// are computed with Poly.h instead of bn_lag. The key setup in LPsiBase::init
// follows cp_pbpsi_gen.

#include "LPsi.h"
#include "Poly.h"
#include "G2Utils.h"
#include "Trapdoor.h"

namespace volePSI
{
    //
    // ===== LPsiBase =====
    //

    details::LPsiBase::LPsiBase()
    {
    }

    details::LPsiBase::~LPsiBase()
    {
        if (mSetup)
        {
            bn_free(s);
            g1_free(SS);

            if (S != nullptr)
            {
                for (u64 i = 0; i <= mReceiverSize; i++)
                {
                    g2_free(S[i]);
                }
                delete[] S;
            }
        }
    }

    void details::LPsiBase::init(
        u64 senderSize,
        u64 receiverSize,
        u64 statSecParam,
        block seed,
        u64 numThreads,
        bool benchTrapdoor)
    {
        mSenderSize = senderSize;
        mReceiverSize = receiverSize;
        mSsp = statSecParam;
        mPrng.SetSeed(seed);
        mNumThreads = numThreads;
        mSetup = true;
        mBenchTrapdoor = benchTrapdoor;

        bn_null(s);
        bn_new(s);

        g1_null(SS);
        g1_new(SS);

        bn_read_str(s, SK, strlen(SK), 16);

        g1_mul_gen(SS, s);

        if (!benchTrapdoor)
        {
            S = new g2_t[receiverSize + 1];

            for (u64 i = 0; i <= receiverSize; ++i)
            {
                g2_null(S[i]);
                g2_new(S[i]);
            }

            g2_get_gen(S[0]);

            for (u64 i = 1; i <= receiverSize; ++i)
            {
                g2_mul(S[i], S[i - 1], s);
            }
        }
    }

    //
    // ===== LPSISender =====
    //

    int LPSISender::cp_pbpsi_ans(
        gt_t *T,
        g1_t *U,
        const g2_t &d,
        const bn_t *inputs)
    {
        int result = RLC_OK;

        bn_t q, t;
        g1_t g;

        bn_null(q);
        bn_null(t);
        g1_null(g);

        try
        {
            bn_new(q);
            bn_new(t);
            g1_new(g);

            // random permutation
            std::vector<uint_t> shuffle(mSenderSize);
            util_perm(shuffle.data(), mSenderSize);

            pc_get_ord(q);

            for (u64 j = 0; j < mSenderSize; j++)
            {
                bn_rand_mod(t, q);
                g1_mul_gen(g, t);
                pc_map(T[j], g, d);

                // u[j] = (ss - inputs[shuffle[j]]*G1) * tj
                g1_mul_gen(U[j], inputs[shuffle[j]]);
                g1_sub(U[j], SS, U[j]);
                g1_mul(U[j], U[j], t);
            }
        }
        catch (...)
        {
            result = RLC_ERR;
        }

        bn_free(q);
        bn_free(t);
        g1_free(g);

        return result;
    }

    Proto LPSISender::run(bn_t *inputs, Socket &chl)
    {
        setTimePoint("LPSISender::run-enter");

        g2_t d;
        g2_null(d);
        g2_new(d);
        std::vector<uint8_t> Buffer(G2_SIZE);

        g1_t *U = new g1_t[mSenderSize];
        gt_t *T = new gt_t[mSenderSize];
        for (u64 i = 0; i < mSenderSize; i++)
        {
            g1_null(U[i]); g1_new(U[i]);
            gt_null(T[i]); gt_new(T[i]);
        }

        // For T_i
        std::vector<uint8_t> tmp(GT_SIZE);
        std::vector<uint8_t> hashBuffer(mSenderSize * DIGEST_SIZE);

        // For U_i
        std::vector<uint8_t> g1Buffer(mSenderSize * G1_SIZE);

        setTimePoint("LPSISender::Setup Phase");

        // --- Step 1: Receive R ---
        co_await chl.recv(Buffer);
        g2_read_bin(d, Buffer.data(), Buffer.size());

        setTimePoint("LPSISender::First Round");

        // --- Step 2: Compute T_i, U_i ---
        int ans_res = cp_pbpsi_ans(T, U, d, inputs);
        if (ans_res != RLC_OK)
            throw std::runtime_error("cp_pbpsi_ans failed");

        for (u64 i = 0; i < mSenderSize; ++i)
        {
            gt_write_bin(tmp.data(), tmp.size(), T[i], 0);

            std::array<uint8_t, DIGEST_SIZE> digest;
            oc::RandomOracle ro(DIGEST_SIZE);
            ro.Update(tmp.data(), tmp.size());
            ro.Final(digest.data());

            memcpy(hashBuffer.data() + i * DIGEST_SIZE, digest.data(), DIGEST_SIZE);
        }

        for (u64 i = 0; i < mSenderSize; ++i)
        {
            uint8_t *dest = g1Buffer.data() + i * G1_SIZE;
            g1_write_bin(dest, G1_SIZE, U[i], 1);
        }

        std::vector<uint8_t> warmup = {0x01};
        co_await chl.send(warmup);
        setTimePoint("LPSISender::Second Round");

        // --- Step 3: Send T_i and U_i ---
        co_await chl.send(hashBuffer);
        co_await chl.send(g1Buffer);
        setTimePoint("LPSISender::Send Ti and Ui");

        for (u64 i = 0; i < mSenderSize; i++)
        {
            g1_free(U[i]);
            gt_free(T[i]);
        }

        delete[] U;
        delete[] T;

        g2_free(d);

        co_await chl.flush();

        setTimePoint("LPSISender::run-end");
    }

    //
    // ===== LPSIReceiver =====
    //

    int LPSIReceiver::cp_pbpsi_ask(g2_t *d, bn_t r, const bn_t *inputs)
    {
        int result = RLC_OK;
        bn_t q;
        bn_null(q);

        bn_t *f = nullptr;
        bn_t *p = nullptr;

        RLC_TRY
        {
            bn_new(q);
            pc_get_ord(q);
            bn_rand_mod(r, q);

            if (mReceiverSize == 0)
            {
                g2_mul_gen(d[0], r);
            }
            else
            {
                f = new bn_t[mReceiverSize + 1];
                for (u64 i = 0; i <= mReceiverSize; i++)
                {
                    bn_null(f[i]);
                    bn_new(f[i]);
                }

                // f(X) = ∏(X - y_i)
                compute_product_poly(f, inputs, mReceiverSize, q);

                // d[0] == g_2^{r f(s)}
                g2_mul_sim_lot_safe(d[0], S, f, mReceiverSize + 1);
                g2_mul(d[0], d[0], r);

                p = new bn_t[mReceiverSize];

                for (u64 i = 0; i < mReceiverSize; i++)
                {
                    bn_null(p[i]);
                    bn_new(p[i]);
                }

                // f_i*
                for (size_t i = 0; i < mReceiverSize; i++)
                {
                    // f_i(X) = f(X) / (X - y_i)
                    poly_divide_linear(p, f, mReceiverSize, inputs[i], q);
                    g2_mul_sim_lot_safe(d[i + 1], S, p, mReceiverSize);
                    g2_mul(d[i + 1], d[i + 1], r);
                }
            }
        }
        RLC_CATCH_ANY
        {
            result = RLC_ERR;
        }
        RLC_FINALLY
        {
        if (f != nullptr)
        {
            for (u64 i = 0; i <= mReceiverSize; i++)
                bn_free(f[i]);
            delete[] f;
        }
        
        if (p != nullptr)
        {
            for (u64 i = 0; i < mReceiverSize; i++)
                bn_free(p[i]);
            delete[] p;
        }
            bn_free(q);
        }

        return result;
    }

    int LPSIReceiver::cp_pbpsi_ask_trapdoor(g2_t *d, const bn_t r, const bn_t *inputs)
    {
        RLC_TRY
        {
            bench_trapdoor_round1(d, nullptr, s, r, inputs, mReceiverSize);
        }
        RLC_CATCH_ANY
        {
            return RLC_ERR;
        }
        return RLC_OK;
    }

    int LPSIReceiver::cp_pbpsi_inth(
        g2_t *d,
        const bn_t *inputs,
        std::vector<uint8_t *> &t,
        g1_t *u)

    {
        int result = RLC_OK;
        gt_t e;
        uint8_t Buffer[GT_SIZE];

        gt_null(e);

        try
        {
            gt_new(e);

            mIntersection.clear();

            if (mReceiverSize > 0)
            {
                for (u64 k = 0; k < mReceiverSize; k++)
                {
                    for (u64 j = 0; j < mSenderSize; j++)
                    {
                        pc_map(e, u[j], d[k + 1]);

                        gt_write_bin(Buffer, sizeof(Buffer), e, 0);

                        std::array<uint8_t, DIGEST_SIZE> digest;
                        oc::RandomOracle ro(DIGEST_SIZE);
                        ro.Update(Buffer, sizeof(Buffer));
                        ro.Final(digest.data());

                        if (memcmp(digest.data(), t[j], DIGEST_SIZE) == 0 &&
                            !gt_is_unity(e))
                        {
                            std::array<uint8_t, BN_SIZE> bin;
                            bn_write_bin(bin.data(), BN_SIZE, inputs[k]);
                            mIntersection.push_back(bin);
                        }
                    }
                }
            }
        }
        catch (...)
        {
            result = RLC_ERR;
        }

        gt_free(e);
        return result;
    }

    Proto LPSIReceiver::run(bn_t *inputs, Socket &chl)
    {
        setTimePoint("LPSIReceiver::run-enter");

        bn_t r;
        bn_null(r);
        bn_new(r);

        g2_t *d = new g2_t[mReceiverSize + 1];
        for (u64 i = 0; i <= mReceiverSize; i++)
        {
            g2_null(d[i]);
            g2_new(d[i]);
        }

        g1_t *u = new g1_t[mSenderSize];
        for (u64 i = 0; i < mSenderSize; i++)
        {
            g1_null(u[i]);
            g1_new(u[i]);
        }
        
        std::vector<uint8_t *> T(mSenderSize);

        std::vector<uint8_t> Buffer(G2_SIZE);
        std::vector<uint8_t> hashBuffer(mSenderSize * DIGEST_SIZE);
        std::vector<uint8_t> g1Buffer(mSenderSize * G1_SIZE);

        setTimePoint("LPSIReceiver::Setup");

        // --- Step 1: Compute and send R
        int res_ask = RLC_OK;
        if (mBenchRound1)
        {
            for (u64 i = 0; i <= mReceiverSize; i++)
                g2_copy(d[i], mBenchRound1[i]);
        }
        else if (mBenchTrapdoor)
        {
            bn_t q;
            bn_null(q);
            bn_new(q);
            pc_get_ord(q);
            bn_rand_mod(r, q);
            bn_free(q);
            res_ask = cp_pbpsi_ask_trapdoor(d, r, inputs);
        }
        else
            res_ask = cp_pbpsi_ask(d, r, inputs);
        if (res_ask != RLC_OK)
            throw std::runtime_error("cp_pbpsi_ask failed");

        setTimePoint("LPSIReceiver::First Round");

        g2_write_bin(Buffer.data(), Buffer.size(), d[0], 1);
        co_await chl.send(Buffer);
        setTimePoint("LPSIReceiver::Send R");

        std::vector<uint8_t> warmup(1);
        co_await chl.recv(warmup);
        
        setTimePoint("LPSIReceiver::Second Round");

        // --- Step 3: Receive T_i and U_i ---
        co_await chl.recv(hashBuffer);
        co_await chl.recv(g1Buffer);

        for (u64 i = 0; i < mSenderSize; ++i)
        {
            T[i] = new uint8_t[DIGEST_SIZE];
            memcpy(T[i], hashBuffer.data() + i * DIGEST_SIZE, DIGEST_SIZE);
        }
        
        for (u64 i = 0; i < mSenderSize; ++i)
            g1_read_bin(u[i], g1Buffer.data() + i * G1_SIZE, G1_SIZE);

        setTimePoint("LPSIReceiver::Receive T_i and U_i");

        // --- Step 4: Retrieve Intersection ---
        int inth_res = cp_pbpsi_inth(
            d, inputs,
            T, u);

        if (inth_res != RLC_OK)
            throw std::runtime_error("cp_pbpsi_inth failed");

        setTimePoint("LPSIReceiver::Intersection Retrieve");

        for (u64 i = 0; i < mSenderSize; i++){
            delete [] T[i];
            g1_free(u[i]);
        }
        delete[] u;

        for (u64 i = 0; i <= mReceiverSize; i++)
            g2_free(d[i]);
        delete[] d;

        bn_free(r);
        setTimePoint("LPSIReceiver::run-end");
    }

} // namespace volePSI
