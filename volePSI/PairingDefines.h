#pragma once
// Shared constants for the pairing-based PSI protocols (LPsi / ELPsi).

#include "relic.h"

// Secret key used by both the ALOS22 and ELPsi protocols.
// NOTE: This is a fixed test key. Do not use in production.
// Taken from RELIC demo/psi-client-server/params.h (Apache License 2.0, see LICENSE.RELIC).
#define SK "258B8F5E39671B337C1E3B87559B579D3F878E5293DF2B01DE1B9E10CA9EC9D0"

namespace volePSI
{
    constexpr size_t DIGEST_SIZE = 32;
    constexpr size_t BN_SIZE     = RLC_FC_BYTES;
    constexpr size_t G1_SIZE     = RLC_PC_BYTES + 1;
    constexpr size_t G2_SIZE     = 2 * RLC_PC_BYTES + 1;
    constexpr size_t GT_SIZE     = 12 * RLC_PC_BYTES;
}
