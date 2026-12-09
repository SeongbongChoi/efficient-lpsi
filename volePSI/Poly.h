#include "relic.h"
#include <vector>
#include <map>

// NTT
inline void compute_root_of_unity(bn_t w, size_t n, bn_t q)
{
    bn_t exp;
    bn_null(exp);

    RLC_TRY
    {
        bn_new(exp);

        bn_sub_dig(exp, q, 1);
        bn_div_dig(exp, exp, n);

        bn_set_dig(w, 5);
        bn_mxp(w, w, exp, q);
    }
    RLC_CATCH_ANY
    {
        RLC_THROW(ERR_CAUGHT);
    }
    RLC_FINALLY
    {
        bn_free(exp);
    }
}

// Cooley-Tukey NTT
inline void ntt_forward(bn_t *a, size_t n, bn_t root, bn_t q, bool inverse)
{
    if (n <= 1)
        return;

    bn_t w, w_pow, temp, t, u;
    bn_null(w);
    bn_null(w_pow);
    bn_null(temp);
    bn_null(t);
    bn_null(u);

    RLC_TRY
    {
        bn_new(w);
        bn_new(w_pow);
        bn_new(temp);
        bn_new(t);
        bn_new(u);

        // Bit-reversal permutation
        for (size_t i = 0, j = 0; i < n; i++)
        {
            if (i < j)
            {
                bn_copy(temp, a[i]);
                bn_copy(a[i], a[j]);
                bn_copy(a[j], temp);
            }

            size_t m = n >> 1;
            while (j >= m && m >= 2)
            {
                j -= m;
                m >>= 1;
            }
            j += m;
        }

        // NTT computation
        for (size_t len = 2; len <= n; len <<= 1)
        {
            bn_t exp;
            bn_null(exp);
            bn_new(exp);

            bn_set_dig(exp, n / len);
            if (inverse)
            {
                bn_t q_minus_1;
                bn_null(q_minus_1);
                bn_new(q_minus_1);
                bn_sub_dig(q_minus_1, q, 1);
                bn_sub(exp, q_minus_1, exp);
                bn_free(q_minus_1);
            }

            bn_mxp(w, root, exp, q);
            bn_free(exp);

            for (size_t start = 0; start < n; start += len)
            {
                bn_set_dig(w_pow, 1);

                for (size_t k = 0; k < len / 2; k++)
                {
                    size_t pos1 = start + k;
                    size_t pos2 = start + k + len / 2;

                    bn_mul(t, w_pow, a[pos2]);
                    bn_mod(t, t, q);

                    bn_copy(u, a[pos1]);

                    bn_add(a[pos1], u, t);
                    bn_mod(a[pos1], a[pos1], q);

                    bn_sub(a[pos2], u, t);
                    bn_mod(a[pos2], a[pos2], q);

                    bn_mul(w_pow, w_pow, w);
                    bn_mod(w_pow, w_pow, q);
                }
            }
        }

        if (inverse)
        {
            bn_t n_inv;
            bn_null(n_inv);
            bn_new(n_inv);
            bn_set_dig(n_inv, n);
            bn_mod_inv(n_inv, n_inv, q);

            for (size_t i = 0; i < n; i++)
            {
                bn_mul(a[i], a[i], n_inv);
                bn_mod(a[i], a[i], q);
            }

            bn_free(n_inv);
        }
    }
    RLC_CATCH_ANY
    {
        RLC_THROW(ERR_CAUGHT);
    }
    RLC_FINALLY
    {
        bn_free(w);
        bn_free(w_pow);
        bn_free(temp);
        bn_free(t);
        bn_free(u);
    }
}

inline void poly_mul_ntt(bn_t *result, const bn_t *a, size_t len_a, const bn_t *b, size_t len_b, bn_t q)
{
    size_t result_len = len_a + len_b - 1;
    size_t n = 1;
    while (n < result_len)
        n <<= 1;

    bn_t *a_padded = nullptr;
    bn_t *b_padded = nullptr;
    bn_t root;
    bn_null(root);

    RLC_TRY
    {
        bn_new(root);
        compute_root_of_unity(root, n, q);

        a_padded = new bn_t[n];
        b_padded = new bn_t[n];

        for (size_t i = 0; i < n; i++)
        {
            bn_null(a_padded[i]);
            bn_null(b_padded[i]);
            bn_new(a_padded[i]);
            bn_new(b_padded[i]);

            if (i < len_a)
                bn_copy(a_padded[i], a[i]);
            else
                bn_set_dig(a_padded[i], 0);

            if (i < len_b)
                bn_copy(b_padded[i], b[i]);
            else
                bn_set_dig(b_padded[i], 0);
        }

        ntt_forward(a_padded, n, root, q, false);
        ntt_forward(b_padded, n, root, q, false);

        for (size_t i = 0; i < n; i++)
        {
            bn_mul(a_padded[i], a_padded[i], b_padded[i]);
            bn_mod(a_padded[i], a_padded[i], q);
        }

        ntt_forward(a_padded, n, root, q, true);

        for (size_t i = 0; i < result_len; i++)
        {
            bn_copy(result[i], a_padded[i]);
        }
    }
    RLC_CATCH_ANY
    {
        RLC_THROW(ERR_CAUGHT);
    }
    RLC_FINALLY
    {
        bn_free(root);
        if (a_padded)
        {
            for (size_t i = 0; i < n; i++)
            {
                bn_free(a_padded[i]);
            }
            delete[] a_padded;
        }
        if (b_padded)
        {
            for (size_t i = 0; i < n; i++)
            {
                bn_free(b_padded[i]);
            }
            delete[] b_padded;
        }
    }
}

inline void compute_product_poly(bn_t *coeffs, const bn_t *x, size_t m, bn_t q)
{
    if (m == 0)
    {
        bn_set_dig(coeffs[0], 1);
        return;
    }

    std::vector<bn_t *> polys;
    std::vector<size_t> lens;

    RLC_TRY
    {
        for (size_t i = 0; i < m; i++)
        {
            bn_t *poly = new bn_t[2];
            bn_null(poly[0]);
            bn_null(poly[1]);
            bn_new(poly[0]);
            bn_new(poly[1]);

            bn_neg(poly[0], x[i]);
            bn_mod(poly[0], poly[0], q);
            bn_set_dig(poly[1], 1);

            polys.push_back(poly);
            lens.push_back(2);
        }

        while (polys.size() > 1)
        {
            std::vector<bn_t *> next_polys;
            std::vector<size_t> next_lens;

            for (size_t i = 0; i < polys.size(); i += 2)
            {
                if (i + 1 < polys.size())
                {
                    size_t new_len = lens[i] + lens[i + 1] - 1;
                    bn_t *result = new bn_t[new_len];

                    for (size_t j = 0; j < new_len; j++)
                    {
                        bn_null(result[j]);
                        bn_new(result[j]);
                        bn_set_dig(result[j], 0);
                    }

                    poly_mul_ntt(result, polys[i], lens[i], polys[i + 1], lens[i + 1], q);

                    next_polys.push_back(result);
                    next_lens.push_back(new_len);

                    for (size_t j = 0; j < lens[i]; j++)
                        bn_free(polys[i][j]);
                    for (size_t j = 0; j < lens[i + 1]; j++)
                        bn_free(polys[i + 1][j]);
                    delete[] polys[i];
                    delete[] polys[i + 1];
                }
                else
                {
                    next_polys.push_back(polys[i]);
                    next_lens.push_back(lens[i]);
                }
            }

            polys = next_polys;
            lens = next_lens;
        }

        if (!polys.empty())
        {
            for (size_t i = 0; i < lens[0]; i++)
            {
                bn_copy(coeffs[i], polys[0][i]);
            }
            for (size_t i = lens[0]; i <= m; i++)
            {
                bn_set_dig(coeffs[i], 0);
            }

            for (size_t i = 0; i < lens[0]; i++)
            {
                bn_free(polys[0][i]);
            }
            delete[] polys[0];
        }
    }
    RLC_CATCH_ANY
    {
        for (auto poly : polys)
        {
            if (poly)
            {
                for (size_t i = 0; i < 2; i++)
                    bn_free(poly[i]);
                delete[] poly;
            }
        }
        RLC_THROW(ERR_CAUGHT);
    }
}

inline void poly_divide_linear(bn_t *quotient, const bn_t *dividend, size_t deg, const bn_t divisor, bn_t q)
{
    bn_t temp;
    bn_null(temp);

    RLC_TRY
    {
        bn_new(temp);

        bn_copy(quotient[deg - 1], dividend[deg]);

        for (int i = deg - 2; i >= 0; i--)
        {
            bn_mul(temp, quotient[i + 1], divisor);
            bn_add(quotient[i], dividend[i + 1], temp);
            bn_mod(quotient[i], quotient[i], q);
        }
    }
    RLC_CATCH_ANY
    {
        RLC_THROW(ERR_CAUGHT);
    }
    RLC_FINALLY
    {
        bn_free(temp);
    }
}

inline void poly_mod(bn_t *rem, size_t *rem_len, const bn_t *a, size_t a_len,
              const bn_t *b, size_t b_len, bn_t q)
{
    if (a_len < b_len)
    {
        *rem_len = a_len;
        for (size_t i = 0; i < a_len; i++)
        {
            bn_copy(rem[i], a[i]);
        }
        return;
    }

    bn_t *temp = new bn_t[a_len];
    bn_t coef, prod, inv;
    bn_null(coef);
    bn_null(prod);
    bn_null(inv);

    RLC_TRY
    {
        bn_new(coef);
        bn_new(prod);
        bn_new(inv);

        for (size_t i = 0; i < a_len; i++)
        {
            bn_null(temp[i]);
            bn_new(temp[i]);
            bn_copy(temp[i], a[i]);
        }

        bn_mod_inv(inv, b[b_len - 1], q);

        for (int i = a_len - 1; i >= (int)(b_len - 1); i--)
        {
            bn_mul(coef, temp[i], inv);
            bn_mod(coef, coef, q);

            for (size_t j = 0; j < b_len; j++)
            {
                bn_mul(prod, coef, b[j]);
                bn_sub(temp[i - b_len + 1 + j], temp[i - b_len + 1 + j], prod);
                bn_mod(temp[i - b_len + 1 + j], temp[i - b_len + 1 + j], q);
            }
        }

        *rem_len = b_len - 1;
        for (size_t i = 0; i < *rem_len; i++)
        {
            bn_copy(rem[i], temp[i]);
        }

        bn_free(coef);
        bn_free(prod);
        bn_free(inv);
    }
    RLC_CATCH_ANY
    {
        RLC_THROW(ERR_CAUGHT);
    }
    RLC_FINALLY
    {
        for (size_t i = 0; i < a_len; i++)
        {
            bn_free(temp[i]);
        }
        delete[] temp;
    }
}

inline void poly_divide(bn_t *quot, const bn_t *dividend, size_t div_len,
                 const bn_t *divisor, size_t divisor_len, bn_t q)
{
    bn_t *temp = new bn_t[div_len];
    bn_t coef, prod, inv;

    bn_null(coef);
    bn_null(prod);
    bn_null(inv);

    RLC_TRY
    {
        bn_new(coef);
        bn_new(prod);
        bn_new(inv);

        for (size_t i = 0; i < div_len; i++)
        {
            bn_null(temp[i]);
            bn_new(temp[i]);
            bn_copy(temp[i], dividend[i]);
        }

        bn_mod_inv(inv, divisor[divisor_len - 1], q);

        for (int i = div_len - 1; i >= (int)(divisor_len - 1); i--)
        {
            bn_mul(coef, temp[i], inv);
            bn_mod(coef, coef, q);

            bn_copy(quot[i - divisor_len + 1], coef);

            for (size_t j = 0; j < divisor_len; j++)
            {
                bn_mul(prod, coef, divisor[j]);
                bn_sub(temp[i - divisor_len + 1 + j], temp[i - divisor_len + 1 + j], prod);
                bn_mod(temp[i - divisor_len + 1 + j], temp[i - divisor_len + 1 + j], q);
            }
        }

        bn_free(coef);
        bn_free(prod);
        bn_free(inv);
    }
    RLC_CATCH_ANY
    {
        RLC_THROW(ERR_CAUGHT);
    }
    RLC_FINALLY
    {
        for (size_t i = 0; i < div_len; i++)
        {
            bn_free(temp[i]);
        }
        delete[] temp;
    }
}
