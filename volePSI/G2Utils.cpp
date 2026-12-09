#ifdef ENABLE_RELIC

#include "G2Utils.h"

#include <algorithm>
#include <cstdlib>

namespace volePSI
{

void g2_mul_sim_lot_safe(g2_t r, g2_t* p, const bn_t* k, u64 n_)
{
    const size_t n = static_cast<size_t>(n_);

    if (n == 0) { ep2_set_infty(r); return; }

    // For n <= 10 the original function hard-codes w=2 (NAF digits <= 1),
    // so int8_t never overflows there — delegate directly.
    if (n <= 10) {
        ep2_mul_sim_lot(r, (const ep2_t*)p, k, n);
        return;
    }

    // --- n > 10 path (Pippenger-like bucket accumulation) ---
    //
    // Cap w at 8: max w-NAF digit = 2^(w-1)-1 = 127, fits in int8_t.
    const size_t len = RLC_FP_BITS + 1;
    const int    w   = std::max(2, std::min(8, static_cast<int>(util_bits_dig(n)) - 2));
    const int    c   = 1 << (w - 2);

    int8_t  ptr;
    int8_t* naf = static_cast<int8_t*>(calloc(4 * n * len, 1));
    ep2_t*  _p  = static_cast<ep2_t*>(calloc(4 * c, sizeof(ep2_t)));

    if (!naf || !_p) { free(naf); free(_p); ep2_set_infty(r); return; }

    bn_t   _k[4], q, x;
    ep2_t  s, t, u, v;
    size_t l = 0, _l[4];

    bn_null(q);  bn_new(q);
    bn_null(x);  bn_new(x);
    ep2_null(s); ep2_new(s);
    ep2_null(t); ep2_new(t);
    ep2_null(u); ep2_new(u);
    ep2_null(v); ep2_new(v);

    for (int i = 0; i < 4; i++) {
        bn_null(_k[i]); bn_new(_k[i]);
        for (int j = 0; j < c; j++) {
            ep2_null(_p[i*c + j]);
            ep2_new(_p[i*c + j]);
            ep2_set_infty(_p[i*c + j]);
        }
    }

    ep2_curve_get_ord(q);
    fp_prime_get_par(x);

    // Compute w-NAF decompositions for all points
    for (size_t i = 0; i < n; i++) {
        bn_mod(_k[0], k[i], q);
        bn_rec_frb(_k, 4, _k[0], x, q, ep_curve_is_pairf() == EP_BN);
        for (int j = 0; j < 4; j++) {
            _l[j] = len;
            bn_rec_naf(&naf[(4*i + j)*len], &_l[j], _k[j], w);
            if (bn_sign(_k[j]) == RLC_NEG) {
                for (size_t m = 0; m < _l[j]; m++)
                    naf[(4*i + j)*len + m] = -naf[(4*i + j)*len + m];
            }
            l = RLC_MAX(l, _l[j]);
        }
    }

    // Bucket accumulation
    ep2_set_infty(s);
    for (int i = static_cast<int>(l) - 1; i >= 0; i--) {
        for (size_t j = 0; j < n; j++) {
            for (int m = 0; m < 4; m++) {
                ptr = naf[(4*j + m)*len + i];
                if (ptr != 0) {
                    ep2_copy(t, p[j]);
                    if (ptr < 0) { ptr = -ptr; ep2_neg(t, t); }
                    ep2_add(_p[m*c + (ptr/2)], _p[m*c + (ptr/2)], t);
                }
            }
        }

        ep2_set_infty(t);
        for (int m = 3; m >= 0; m--) {
            ep2_frb(t, t, 1);
            ep2_set_infty(u);
            ep2_set_infty(v);
            for (int j = c - 1; j >= 0; j--) {
                ep2_add(u, u, _p[m*c + j]);
                if (j == 0) ep2_dbl(v, v);
                ep2_add(v, v, u);
                ep2_set_infty(_p[m*c + j]);
            }
            ep2_add(t, t, v);
        }
        ep2_dbl(s, s);
        ep2_add(s, s, t);
    }

    ep2_norm(r, s);

    // Cleanup
    bn_free(q); bn_free(x);
    ep2_free(s); ep2_free(t); ep2_free(u); ep2_free(v);
    for (int i = 0; i < 4; i++) {
        bn_free(_k[i]);
        for (int j = 0; j < c; j++) ep2_free(_p[i*c + j]);
    }
    free(_p);
    free(naf);
}

void g1_mul_sim_lot_safe(g1_t r, g1_t* p, const bn_t* k, u64 n_)
{
    const size_t n = static_cast<size_t>(n_);

    if (n == 0) { ep_set_infty(r); return; }

    if (n <= 10) {
        ep_mul_sim_lot(r, (const ep_t*)p, k, n);
        return;
    }

    const size_t len = RLC_FP_BITS + 1;
    const int    w   = std::max(2, std::min(8, static_cast<int>(util_bits_dig(n)) - 2));
    const int    c   = 1 << (w - 2);

    int8_t  ptr;
    int8_t* naf = static_cast<int8_t*>(calloc(2 * n * len, 1));
    ep_t*   _p  = static_cast<ep_t*>(calloc(2 * c, sizeof(ep_t)));

    if (!naf || !_p) { free(naf); free(_p); ep_set_infty(r); return; }

    bn_t   _k[2], q;
    ep_t   s, t, u, v;
    size_t l = 0, _l[2];

    bn_null(q);  bn_new(q);
    ep_null(s);  ep_new(s);
    ep_null(t);  ep_new(t);
    ep_null(u);  ep_new(u);
    ep_null(v);  ep_new(v);

    for (int i = 0; i < 2; i++) {
        bn_null(_k[i]); bn_new(_k[i]);
        for (int j = 0; j < c; j++) {
            ep_null(_p[i*c + j]);
            ep_new(_p[i*c + j]);
            ep_set_infty(_p[i*c + j]);
        }
    }

    ep_curve_get_ord(q);

    for (size_t i = 0; i < n; i++) {
        bn_mod(_k[0], k[i], q);
        int sk = bn_sign(_k[0]);
        bn_rec_glv(_k[0], _k[1], _k[0], q, ep_curve_get_v1(), ep_curve_get_v2());
        if (sk == RLC_NEG) {
            bn_neg(_k[0], _k[0]);
            bn_neg(_k[1], _k[1]);
        }
        for (int j = 0; j < 2; j++) {
            _l[j] = len;
            bn_rec_naf(&naf[(2*i + j)*len], &_l[j], _k[j], w);
            if (bn_sign(_k[j]) == RLC_NEG) {
                for (size_t m = 0; m < _l[j]; m++)
                    naf[(2*i + j)*len + m] = -naf[(2*i + j)*len + m];
            }
            l = RLC_MAX(l, _l[j]);
        }
    }

    ep_set_infty(s);
    for (int i = static_cast<int>(l) - 1; i >= 0; i--) {
        for (size_t j = 0; j < n; j++) {
            for (int m = 0; m < 2; m++) {
                ptr = naf[(2*j + m)*len + i];
                if (ptr != 0) {
                    ep_copy(t, p[j]);
                    if (ptr < 0) { ptr = -ptr; ep_neg(t, t); }
                    ep_add(_p[m*c + (ptr/2)], _p[m*c + (ptr/2)], t);
                }
            }
        }

        ep_set_infty(t);
        for (int m = 1; m >= 0; m--) {
            ep_psi(t, t);
            ep_set_infty(u);
            ep_set_infty(v);
            for (int j = c - 1; j >= 0; j--) {
                ep_add(u, u, _p[m*c + j]);
                if (j == 0) ep_dbl(v, v);
                ep_add(v, v, u);
                ep_set_infty(_p[m*c + j]);
            }
            ep_add(t, t, v);
        }
        ep_dbl(s, s);
        ep_add(s, s, t);
    }

    ep_norm(r, s);

    bn_free(q);
    ep_free(s); ep_free(t); ep_free(u); ep_free(v);
    for (int i = 0; i < 2; i++) {
        bn_free(_k[i]);
        for (int j = 0; j < c; j++) ep_free(_p[i*c + j]);
    }
    free(_p);
    free(naf);
}

} // namespace volePSI

#endif // ENABLE_RELIC
