#pragma once

#ifdef ENABLE_RELIC

#include "cryptoTools/Common/CLP.h"
#include "volePSI/Defines.h"

void Trapdoor_sh_test(const oc::CLP& cmd);
void Trapdoor_mal_test(const oc::CLP& cmd);
void Trapdoor_alos_test(const oc::CLP& cmd);

#endif // ENABLE_RELIC
