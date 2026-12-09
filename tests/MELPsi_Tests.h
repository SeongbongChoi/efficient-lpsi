#pragma once

#ifdef ENABLE_RELIC

#include "cryptoTools/Common/CLP.h"
#include "volePSI/Defines.h"

void MELPsi_empty_test(const oc::CLP& cmd);
void MELPsi_partial_test(const oc::CLP& cmd);
void MELPsi_full_test(const oc::CLP& cmd);
void MELPsi_abort_test(const oc::CLP& cmd);
void MELPsi_perf_test(const oc::CLP& cmd);

#endif // ENABLE_RELIC
