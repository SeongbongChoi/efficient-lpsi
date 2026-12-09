#pragma once

#ifdef ENABLE_RELIC

#include "relic.h"
#include "volePSI/Defines.h"

namespace volePSI
{

// g2_mul_sim_lot / g1_mul_sim_lot with the NAF buffer on the heap.  With
// ALLOC=AUTO, RELIC allocates it (4n resp. 2n * 382 bytes) with alloca, which
// overflows an 8 MB stack from n = 2^14.  The window is capped at 8 so that
// w-NAF digits fit in int8_t without truncation.
void g2_mul_sim_lot_safe(g2_t r, g2_t* p, const bn_t* k, u64 n);
void g1_mul_sim_lot_safe(g1_t r, g1_t* p, const bn_t* k, u64 n);

} // namespace volePSI

#endif // ENABLE_RELIC
