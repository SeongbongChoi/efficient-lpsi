#pragma once
// Benchmark only: Round 1 witnesses computed from the setup trapdoor s.

#include "relic.h"
#include <stdexcept>

namespace volePSI
{
    // Q0 == nullptr: Q[0] = g2^{r f(s)},   Q[j+1] = g2^{r f(s)/(s - y_j)}
    // Q0 != nullptr: Q0 = g2^{r f(s)}, Q[0] = g2^{r s f(s)}, Q[j+1] = g2^{r s f(s)/(s - y_j)}
    inline void bench_trapdoor_round1(g2_t *Q, ep2_st *Q0, const bn_t s, const bn_t r, const bn_t *y, size_t m)
    {
        bn_t q, rf, d, e;
        bn_null(q); bn_null(rf); bn_null(d); bn_null(e);
        bn_new(q); bn_new(rf); bn_new(d); bn_new(e);
        pc_get_ord(q);

        bn_t *inv = new bn_t[m];

        bn_copy(rf, r);
        for (size_t j = 0; j < m; j++)
        {
            bn_sub(d, s, y[j]);
            bn_mod(d, d, q);
            if (bn_sign(d) == RLC_NEG)
                bn_add(d, d, q);
            if (bn_is_zero(d))
                throw std::runtime_error("bench_trapdoor_round1: y_j = s");

            bn_mul(rf, rf, d);
            bn_mod(rf, rf, q);

            bn_null(inv[j]);
            bn_new(inv[j]);
            bn_mod_inv(inv[j], d, q);
        }

        if (Q0 != nullptr)
        {
            g2_mul_gen(Q0, rf);
            bn_mul(rf, rf, s);
            bn_mod(rf, rf, q);
        }

        g2_mul_gen(Q[0], rf);
        for (size_t j = 0; j < m; j++)
        {
            bn_mul(e, rf, inv[j]);
            bn_mod(e, e, q);
            g2_mul_gen(Q[j + 1], e);
            bn_free(inv[j]);
        }

        delete[] inv;
        bn_free(q); bn_free(rf); bn_free(d); bn_free(e);
    }
}
