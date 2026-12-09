// The function cp_pbpsi_ask and the key setup in MELPsiBase::init are adapted
// from RELIC (https://github.com/relic-toolkit/relic, commit 9fc7356),
// src/cp/relic_cp_pbpsi.c (cp_pbpsi_ask, cp_pbpsi_gen).
// Copyright (c) 2022 RELIC Authors. Used under the Apache License 2.0
// (see LICENSE.RELIC).
// Changes: ported from C to C++. In cp_pbpsi_ask, the polynomial coefficients
// are computed with Poly.h instead of bn_lag, and r is sampled nonzero. The
// additional element Q0 of the malicious protocol is also computed.

#include "MELPsi.h"
#include "Poly.h"
#include "G2Utils.h"
#include "Trapdoor.h"

namespace volePSI
{
    // T = H("MELPSI-H2" || x || e), x as BN_SIZE big-endian bytes, e uncompressed.
    static const char kTagDst[] = "MELPSI-H2";

    //
    // ===== MELPsiBase =====
    //

    details::MELPsiBase::MELPsiBase()
    {
    }

    details::MELPsiBase::~MELPsiBase()
    {
        if (mSetup)
        {
            bn_free(s);
            g1_free(SS);

            if (S != nullptr)
            {
                for (u64 i = 0; i <= mReceiverSize + 1; i++)
                    g2_free(S[i]);

                delete[] S;
            }
        }
    }

    void details::MELPsiBase::init(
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
            S = new g2_t[receiverSize + 2];

            for (u64 i = 0; i <= receiverSize + 1; ++i)
            {
                g2_null(S[i]);
                g2_new(S[i]);
            }

            g2_get_gen(S[0]);

            for (u64 i = 1; i <= receiverSize + 1; ++i)
            {
                g2_mul(S[i], S[i - 1], s);
            }
        }

        mOkvsPaxos.init(senderSize, 3, 40, PaxosParam::Binary, seed);
        mOkvsSize = mOkvsPaxos.size();

        mOkvsData.resize(mOkvsSize);
        for (u64 i = 0; i < mOkvsSize; i++)
            g1_set_infty(mOkvsData[i].value);
    }

    //
    // ===== MELPSISender =====
    //

    bool MELPSISender::cp_pbpsi_check(const g2_t &Q, const g2_t &Q0)
    {
        if (g2_is_infty(Q) || g2_is_infty(Q0) || !g2_is_valid(Q) || !g2_is_valid(Q0))
            return false;

        g1_t g;
        gt_t e1, e2;
        g1_null(g);
        gt_null(e1);
        gt_null(e2);
        g1_new(g);
        gt_new(e1);
        gt_new(e2);

        // e(g_1, Q) == e(S', Q_0)
        g1_get_gen(g);
        pc_map(e1, g, Q);
        pc_map(e2, SS, Q0);
        bool ok = gt_cmp(e1, e2) == RLC_EQ;

        g1_free(g);
        gt_free(e1);
        gt_free(e2);
        return ok;
    }

    int MELPSISender::cp_pbpsi_ans_okvs(
        std::vector<uint8_t *> &T,
        const g2_t &Q,
        const bn_t *inputs)
    {
        int result = RLC_OK;

        bn_t q;
        bn_null(q);

        bn_t t;
        bn_null(t);

        g1_t g;
        g1_null(g);

        g1_t U;
        g1_null(U);

        try
        {
            std::vector<RelicG1> okvs_values(mSenderSize);
            std::vector<uint_t> perm(mSenderSize);
            std::vector<uint8_t> tags(mSenderSize * DIGEST_SIZE);

            bn_new(q);
            pc_get_ord(q);

            bn_new(t);
            g1_new(g);
            g1_new(U);

            for (u64 i = 0; i < mSenderSize; i++)
            {
                gt_t e;
                gt_null(e);
                gt_new(e);

                // g = g_1^{t_i}
                bn_rand_mod(t, q);
                g1_mul_gen(g, t);

                // e = e(g_1^{t_i}, Q)
                pc_map(e, g, Q);

                // U_i = g_1^{(s - x_i) t_i}
                g1_mul_gen(U, inputs[i]);
                g1_sub(U, SS, U);
                g1_mul(U, U, t);

                g1_copy(okvs_values[i].value, U);

                std::vector<uint8_t> buffer(GT_SIZE);
                gt_write_bin(buffer.data(), buffer.size(), e, 0);

                std::array<uint8_t, BN_SIZE> xb;
                bn_write_bin(xb.data(), BN_SIZE, inputs[i]);

                // T_i = H("MELPSI-H2" || x_i || e)
                oc::RandomOracle ro(DIGEST_SIZE);
                ro.Update(kTagDst, sizeof(kTagDst) - 1);
                ro.Update(xb.data(), xb.size());
                ro.Update(buffer.data(), buffer.size());
                ro.Final(tags.data() + i * DIGEST_SIZE);

                gt_free(e);
            }

            // T_{pi(1)}, ..., T_{pi(n)}
            util_perm(perm.data(), mSenderSize);
            for (u64 i = 0; i < mSenderSize; i++)
                memcpy(T[i], tags.data() + perm[i] * DIGEST_SIZE, DIGEST_SIZE);

            mOkvsPaxos.solve<RelicG1>(inputs, mSenderSize, okvs_values, mOkvsData, &mPrng);
        }

        catch (const std::exception &ex)
        {
            std::cerr << "OKVS solve failed: " << ex.what() << std::endl;
            result = RLC_ERR;
        }

        bn_free(q);

        return result;
    }

    Proto MELPSISender::run(bn_t *inputs, Socket &chl)
    {
        setTimePoint("MELPSISender::run-enter");

        g2_t Q, Q0;
        g2_null(Q);
        g2_null(Q0);
        g2_new(Q);
        g2_new(Q0);

        std::vector<uint8_t> Buffer(2 * G2_SIZE);

        std::vector<uint8_t *> T(mSenderSize);
        for (u64 i = 0; i < mSenderSize; i++)
        {
            T[i] = new uint8_t[DIGEST_SIZE];
            memset(T[i], 0x00, DIGEST_SIZE);
        }

        std::vector<uint8_t> hashBuffer(mSenderSize * DIGEST_SIZE);
        std::vector<uint8_t> okvsBuffer(mOkvsSize * G1_SIZE);

        setTimePoint("MELPSISender::Setup Phase");

        // --- Step 1: Receive (Q, Q_0) ---
        co_await chl.recv(Buffer);
        g2_read_bin(Q, Buffer.data(), G2_SIZE);
        g2_read_bin(Q0, Buffer.data() + G2_SIZE, G2_SIZE);
        setTimePoint("MELPSISender::First Round");

        // --- Step 2: Check, compute T_i and OKVS
        if (!cp_pbpsi_check(Q, Q0))
            throw std::runtime_error("MELPSISender: abort, malformed (Q, Q_0)");

        int ans_res = cp_pbpsi_ans_okvs(T, Q, inputs);
        if (ans_res != RLC_OK)
            throw std::runtime_error("cp_pbpsi_ans_okvs failed");

        for (u64 i = 0; i < mSenderSize; i++)
            memcpy(hashBuffer.data() + i * DIGEST_SIZE, T[i], DIGEST_SIZE);

        for (u64 i = 0; i < mOkvsSize; i++)
        {
            uint8_t *dest = okvsBuffer.data() + i * G1_SIZE;
            g1_write_bin(dest, G1_SIZE, mOkvsData[i].value, 1);
        }

        std::vector<uint8_t> warmup = {0x01};
        co_await chl.send(warmup);

        setTimePoint("MELPSISender::Second Round");

        // --- Step 3: Send T_i and P
        co_await chl.send(hashBuffer);
        co_await chl.send(okvsBuffer);
        setTimePoint("MELPSISender::Send Ti and Pi");

        for (u64 i = 0; i < mSenderSize; i++)
            delete[] T[i];

        g2_free(Q);
        g2_free(Q0);

        setTimePoint("MELPSISender::run-end");
    }

    //
    // ===== MELPSIReceiver =====
    //

    int MELPSIReceiver::cp_pbpsi_ask(g2_t *Q, g2_t Q0, bn_t r, const bn_t *inputs)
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
            do
            {
                bn_rand_mod(r, q);
            } while (bn_is_zero(r));

            if (mReceiverSize == 0)
            {
                // Q = S_1^r, Q_0 = g_2^r
                g2_mul(Q[0], S[1], r);
                g2_mul_gen(Q0, r);
            }
            else
            {
                f = new bn_t[mReceiverSize + 1];
                for (u64 i = 0; i <= mReceiverSize; i++)
                {
                    bn_null(f[i]);
                    bn_new(f[i]);
                }

                // f(X) = ∏(X - y_i), f*(X) = X f(X)
                compute_product_poly(f, inputs, mReceiverSize, q);

                // Q_0 = g_2^{r f*_0(s)} = g_2^{r f(s)}
                g2_mul_sim_lot_safe(Q0, S, f, mReceiverSize + 1);
                g2_mul(Q0, Q0, r);

                // Q = g_2^{r f*(s)}
                g2_mul_sim_lot_safe(Q[0], S + 1, f, mReceiverSize + 1);
                g2_mul(Q[0], Q[0], r);

                p = new bn_t[mReceiverSize];
                for (u64 i = 0; i < mReceiverSize; i++)
                {
                    bn_null(p[i]);
                    bn_new(p[i]);
                }

                for (u64 i = 0; i < mReceiverSize; i++)
                {
                    // f*_i(X) = f*(X) / (X - y_i) = X f_i(X)
                    poly_divide_linear(p, f, mReceiverSize, inputs[i], q);

                    // Q[i+1] = g_2^{r f*_i(s)}
                    g2_mul_sim_lot_safe(Q[i + 1], S + 1, p, mReceiverSize);
                    g2_mul(Q[i + 1], Q[i + 1], r);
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

    int MELPSIReceiver::cp_pbpsi_ask_trapdoor(g2_t *Q, g2_t Q0, const bn_t r, const bn_t *inputs)
    {
        RLC_TRY
        {
            bench_trapdoor_round1(Q, Q0, s, r, inputs, mReceiverSize);
        }
        RLC_CATCH_ANY
        {
            return RLC_ERR;
        }
        return RLC_OK;
    }

    int MELPSIReceiver::cp_pbpsi_inth_okvs(
        const g2_t *Q,
        const bn_t *inputs,
        std::vector<uint8_t *> &T)
    {
        int result = RLC_OK;
        gt_t e;
        g1_t Uprime;

        gt_null(e);
        g1_null(Uprime);

        
        std::vector<uint8_t> buffer(GT_SIZE);

        try
        {
            gt_new(e);
            g1_new(Uprime);

            mIntersection.clear();

            std::vector<RelicG1> decoded_values(mReceiverSize);

            mOkvsPaxos.decode<RelicG1>(inputs, mReceiverSize, decoded_values, mOkvsData);

            for (u64 k = 0; k < mReceiverSize; k++)
            {
                g1_copy(Uprime, decoded_values[k].value);
                pc_map(e, Uprime, Q[k + 1]);

                gt_write_bin(buffer.data(), buffer.size(), e, 0);

                std::array<uint8_t, BN_SIZE> xb;
                bn_write_bin(xb.data(), BN_SIZE, inputs[k]);

                std::array<uint8_t, DIGEST_SIZE> digest;
                oc::RandomOracle ro(DIGEST_SIZE);
                ro.Update(kTagDst, sizeof(kTagDst) - 1);
                ro.Update(xb.data(), xb.size());
                ro.Update(buffer.data(), buffer.size());
                ro.Final(digest.data());

                for (u64 j = 0; j < mSenderSize; j++)
                {
                    if (memcmp(digest.data(), T[j], DIGEST_SIZE) == 0 &&
                        !gt_is_unity(e))
                    {
                        std::array<uint8_t, RLC_FC_BYTES> bin;
                        bn_write_bin(bin.data(), RLC_FC_BYTES, inputs[k]);
                        mIntersection.push_back(bin);
                        break;
                    }
                }
            }
        }
        catch (const std::exception &ex)
        {
            std::cerr << "OKVS decode failed: " << ex.what() << std::endl;
            result = RLC_ERR;
        }

        gt_free(e);
        g1_free(Uprime);
        return result;
    }

    Proto MELPSIReceiver::run(bn_t *inputs, Socket &chl)
    {
        setTimePoint("MELPSIReceiver::run-enter");

        bn_t r;
        bn_null(r);
        bn_new(r);

        g2_t Q0;
        g2_null(Q0);
        g2_new(Q0);

        g2_t *Q = new g2_t[mReceiverSize + 1];
        for (u64 i = 0; i <= mReceiverSize; i++)
        {
            g2_null(Q[i]);
            g2_new(Q[i]);
        }

        std::vector<uint8_t> Buffer(2 * G2_SIZE);
        std::vector<uint8_t> hashBuffer(mSenderSize * DIGEST_SIZE);
        std::vector<uint8_t *> T(mSenderSize);
        std::vector<uint8_t> okvsBuffer(mOkvsSize * G1_SIZE);

        setTimePoint("MELPSIReceiver::Setup");

        // --- Step 1: Compute and send (Q, Q_0) ---
        int res_ask = RLC_OK;
        if (mBenchRound1)
        {
            for (u64 i = 0; i <= mReceiverSize; i++)
                g2_copy(Q[i], mBenchRound1[i]);
            g2_copy(Q0, mBenchRound1[mReceiverSize + 1]);
        }
        else if (mBenchTrapdoor)
        {
            bn_t q;
            bn_null(q);
            bn_new(q);
            pc_get_ord(q);
            do
            {
                bn_rand_mod(r, q);
            } while (bn_is_zero(r));
            bn_free(q);
            res_ask = cp_pbpsi_ask_trapdoor(Q, Q0, r, inputs);
        }
        else
            res_ask = cp_pbpsi_ask(Q, Q0, r, inputs);
        if (res_ask != RLC_OK)
            throw std::runtime_error("cp_pbpsi_ask failed");

        setTimePoint("MELPSIReceiver::First Round");

        g2_write_bin(Buffer.data(), G2_SIZE, Q[0], 1);
        g2_write_bin(Buffer.data() + G2_SIZE, G2_SIZE, Q0, 1);
        co_await chl.send(Buffer);

        setTimePoint("MELPSIReceiver::Send Q");

        // --- Step 2: Second Round ---
        std::vector<uint8_t> warmup(1);
        co_await chl.recv(warmup);

        setTimePoint("MELPSIReceiver::Second Round");

        co_await chl.recv(hashBuffer);
        co_await chl.recv(okvsBuffer);

        for (u64 i = 0; i < mSenderSize; i++)
        {
            T[i] = new uint8_t[DIGEST_SIZE];
            memcpy(T[i], hashBuffer.data() + i * DIGEST_SIZE, DIGEST_SIZE);
        }

        for (u64 i = 0; i < mOkvsSize; i++)
        {
            const uint8_t *src = okvsBuffer.data() + i * G1_SIZE;

            bool is_all_zero = true;
            for (u64 j = 0; j < G1_SIZE; ++j)
            {
                if (src[j] != 0)
                {
                    is_all_zero = false;
                    break;
                }
            }

            if (is_all_zero)
                g1_set_infty(mOkvsData[i].value);
            else
                g1_read_bin(mOkvsData[i].value, src, G1_SIZE);
        }

        setTimePoint("MELPSIReceiver::Receive T_i and P");

        // --- Step 3: Retrieve Intersection ---
        int inth_res = cp_pbpsi_inth_okvs(Q, inputs, T);
        if (inth_res != RLC_OK)
            throw std::runtime_error("cp_pbpsi_inth_okvs failed");

        setTimePoint("MELPSIReceiver::Intersection Retrieve");

        for (u64 i = 0; i < mSenderSize; i++)
            delete[] T[i];

        for (u64 i = 0; i <= mReceiverSize; i++)
            g2_free(Q[i]);
        delete[] Q;

        g2_free(Q0);
        bn_free(r);

        setTimePoint("MELPSIReceiver::run-end");
    }

} // namespace volePSI
