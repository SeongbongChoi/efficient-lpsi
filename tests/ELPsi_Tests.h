#pragma once

#ifdef ENABLE_RELIC

#include "cryptoTools/Common/CLP.h"
#include "volePSI/Defines.h"

void ELPsi_empty_test(const oc::CLP& cmd);
void ELPsi_partial_test(const oc::CLP& cmd);
void ELPsi_full_test(const oc::CLP& cmd);
void ELPsi_perf_test(const oc::CLP& cmd);

#endif // ENABLE_RELIC