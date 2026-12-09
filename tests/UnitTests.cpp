

#include "cryptoTools/Common/Log.h"
#include <functional>
#include "UnitTests.h"

// #include "Paxos_Tests.h"
// #include "RsOprf_Tests.h"
// #include "RsOpprf_Tests.h"
// #include "RsPsi_Tests.h"
// #include "RsCpsi_Tests.h"
// #include "GMW_Tests.h"
// #include "volePSI/GMW/Circuit.h"
// #include "FileBase_Tests.h"

#include "ELPsi_Tests.h"
#include "LPsi_Tests.h"
#include "MELPsi_Tests.h"
#include "Trapdoor_Tests.h"
#include "Benchmark.h"

namespace volePSI_Tests
{
    using namespace volePSI;
    oc::TestCollection Tests([](oc::TestCollection& t) {
        t.add("ELPsi_empty_test                      ", ELPsi_empty_test);
        t.add("ELPsi_partial_test                    ", ELPsi_partial_test);
        t.add("ELPsi_full_test                       ", ELPsi_full_test);
        t.add("ELPsi_perf_test                       ", ELPsi_perf_test);

        t.add("LPsi_empty_test                      ", LPsi_empty_test);
        t.add("LPsi_partial_test                    ", LPsi_partial_test);
        t.add("LPsi_full_test                       ", LPsi_full_test);
        t.add("LPsi_perf_test                       ", LPsi_perf_test);

        t.add("Benchmark_okvs                       ", [](const oc::CLP& cmd){ benchmarkOkvs(cmd); });
        t.add("Benchmark_poly                       ", [](const oc::CLP& cmd){ benchmarkPoly(cmd); });
        t.add("Benchmark_group                      ", [](const oc::CLP& cmd){ benchmarkGroup(cmd); });

        t.add("MELPsi_empty_test                     ", MELPsi_empty_test);
        t.add("MELPsi_partial_test                   ", MELPsi_partial_test);
        t.add("MELPsi_full_test                      ", MELPsi_full_test);
        t.add("MELPsi_abort_test                     ", MELPsi_abort_test);

        t.add("Trapdoor_sh_test                      ", Trapdoor_sh_test);
        t.add("Trapdoor_mal_test                     ", Trapdoor_mal_test);
        t.add("Trapdoor_alos_test                    ", Trapdoor_alos_test);

        t.add("MELPsi_perf_test                      ", MELPsi_perf_test);

    });
}
