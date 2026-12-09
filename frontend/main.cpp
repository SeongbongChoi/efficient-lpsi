#include "tests/UnitTests.h"
#include "tests/Benchmark.h"
#include "cryptoTools/Common/Log.h"

int main(int argc, char** argv)
{
    oc::CLP cmd(argc, argv);

    if (cmd.isSet("micro"))
    {
        benchmarkMicro(cmd);
    }
    else if (cmd.isSet("u"))
    {
        auto r = volePSI_Tests::Tests.runIf(cmd);
        return r == oc::TestCollection::Result::failed;
    }
    else
    {
        std::cout << oc::Color::Green << "Benchmark programs:\n" << oc::Color::Default
            << "   -u 3 -nn <n> -mm <m> : Run ELPsi performance test.\n"
            << "   -u 18 -nn <n> -mm <m>: Run MELPsi performance test.\n"
            << "   -u 7 -nn <n> -mm <m> : Run LPsi (ALOS22) performance test.\n"
            << "      -nn <value>: log2 size of sender's set.\n"
            << "      -mm <value>: log2 size of receiver's set.\n"
            << "      -port <value>: TCP on localhost:<value> (default 1212: AsioSocket::makePair).\n"
            << "      -trapdoor: receiver's first round with the setup trapdoor (benchmark only).\n"
            << "      -senders-k <k>: k senders against one first round.\n"
            << "   -micro               : Run micro benchmarks (okvs/poly/group).\n"
            << "      -okvs / -poly / -group: run specific benchmark.\n\n"

            << oc::Color::Green << "Unit tests:\n" << oc::Color::Default
            << "   -u           : Run all unit tests.\n"
            << "   -u -list     : List all unit tests.\n"
            << "   -u 10 15     : Run unit test 10 and 15.\n"
            << "   -u psi       : Run unit tests containing \"psi\".\n\n"
            ;
    }

    return 0;
}
