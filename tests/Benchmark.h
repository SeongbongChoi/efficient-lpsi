#pragma once

#include "cryptoTools/Common/CLP.h"

// Each function prints its own table for the given sizes.
// Common flags:
//   -trials <n>   number of trials to average (default: 10)
//   -nn <n>       max log2 set size to benchmark (default: 12)
//
// OKVS:       key=bn_t, value=RelicG1, Binary dense (ELPsi setting)
// Polynomial: NTT-based product poly + n synthetic divisions
// Group:      n pairings (G1 x G2 -> GT) + G2 multi-exponentiation

void benchmarkOkvs (const oc::CLP& cmd);
void benchmarkPoly (const oc::CLP& cmd);
void benchmarkGroup(const oc::CLP& cmd);

// Runs all three sections.
void benchmarkMicro(const oc::CLP& cmd);
