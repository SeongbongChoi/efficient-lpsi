#include "ELPsi_Tests.h"
#include "volePSI/ELPsi.h"

#include <sys/resource.h>
#include "cryptoTools/Network/IOService.h"
#include "cryptoTools/Network/Session.h"
#include "coproto/Socket/LocalAsyncSock.h"
#include "coproto/Socket/AsioSocket.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"
#include "Common.h"
#include "SocketPair.h"
#include "PerfSenders.h"

using namespace std;
using namespace volePSI;
using namespace oc;
using coproto::LocalAsyncSocket;
using coproto::AsioSocket;

namespace
{
    u64 runELpsi(
        bn_t *recvSet,
        bn_t *sendSet,
        u64 n,
        u64 m,
        u64 nt)
    {
        auto sockets = LocalAsyncSocket::makePair();

        ELPSIReceiver recver;
        ELPSISender sender;

        block commonSeed = oc::toBlock(42, 42);
        recver.init(n, m, 40, commonSeed, nt);
        sender.init(n, m, 40, commonSeed, nt);

        auto p0 = recver.run(recvSet, sockets[0]);
        auto p1 = sender.run(sendSet, sockets[1]);

        eval(p0, p1);

        return recver.mIntersection.size();
    }
}

void ELPsi_empty_test(const oc::CLP &cmd)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 12));
    u64 m = cmd.getOr("m", 1ull << cmd.getOr("mm", 12));

    bn_t *sendSet = new bn_t[n];
    bn_t *recvSet = new bn_t[m];

    for (u64 i = 0; i < n; ++i)
    {
        bn_null(sendSet[i]);
        bn_new(sendSet[i]);
        bn_set_dig(sendSet[i], i + n + 1000);
    }
    for (u64 i = 0; i < m; ++i)
    {
        bn_null(recvSet[i]);
        bn_new(recvSet[i]);
        bn_set_dig(recvSet[i], i + 1);
    }

    u64 interSize = runELpsi(recvSet, sendSet, n, m, 1);

    if (interSize != 0)
        throw RTE_LOC;

    for (u64 i = 0; i < n; ++i)
        bn_free(sendSet[i]);
    for (u64 i = 0; i < m; ++i)
        bn_free(recvSet[i]);
    delete[] sendSet;
    delete[] recvSet;

    std::cout << std::endl;
    std::cout << "ELPsi empty test passed (n: " << n << ", m: " << m << ", intersection size: " << interSize << ")" << std::endl;
}

void ELPsi_partial_test(const oc::CLP &cmd)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 12));
    u64 m = cmd.getOr("m", 1ull << cmd.getOr("mm", 12));

    bn_t *sendSet = new bn_t[n];
    bn_t *recvSet = new bn_t[m];

    for (u64 i = 0; i < n; ++i)
    {
        bn_null(sendSet[i]);
        bn_new(sendSet[i]);
        bn_set_dig(sendSet[i], i + 1);
    }

    for (u64 i = 0; i < m; ++i)
    {
        bn_null(recvSet[i]);
        bn_new(recvSet[i]);
        bn_set_dig(recvSet[i], i + 1);
    }

    std::set<u64> exp;
    for (u64 i = 0; i < n; ++i)
    {
        if (i % 2 == 0)
            exp.insert(i + 1);

        else
            bn_set_dig(sendSet[i], i + n + 1000);
    }

    u64 interSize = runELpsi(recvSet, sendSet, n, m, 1);

    if (interSize != exp.size())
        throw RTE_LOC;

    for (u64 i = 0; i < n; ++i)
        bn_free(sendSet[i]);
    for (u64 i = 0; i < m; ++i)
        bn_free(recvSet[i]);
    delete[] sendSet;
    delete[] recvSet;

    std::cout << std::endl;
    std::cout << "ELPsi partial test passed (n: " << n << ", m: " << m << ", intersection size: " << interSize << ")" << std::endl;
}

void ELPsi_full_test(const oc::CLP &cmd)
{
    struct rlimit rl;
    rl.rlim_cur = 64 * 1024 * 1024;
    rl.rlim_max = 64 * 1024 * 1024;

    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 12));
    u64 m = cmd.getOr("m", 1ull << cmd.getOr("mm", 12));

    bn_t *sendSet = new bn_t[n];
    bn_t *recvSet = new bn_t[m];

    for (u64 i = 0; i < n; ++i)
    {
        bn_null(sendSet[i]);
        bn_new(sendSet[i]);
        bn_set_dig(sendSet[i], i + 1);
    }

    for (u64 i = 0; i < m; ++i)
    {
        bn_null(recvSet[i]);
        bn_new(recvSet[i]);
        bn_set_dig(recvSet[i], i + 1);
    }

    u64 interSize = runELpsi(recvSet, sendSet, n, m, 1);

    if (interSize != n)
        throw RTE_LOC;

    for (u64 i = 0; i < n; ++i)
        bn_free(sendSet[i]);
    for (u64 i = 0; i < m; ++i)
        bn_free(recvSet[i]);

    delete[] sendSet;
    delete[] recvSet;

    std::cout << std::endl;
    std::cout << "ELPsi full test passed (n: " << n << ", m: " << m << ", intersection size: " << interSize << ")" << std::endl;
}

void ELPsi_perf_test(const oc::CLP &cmd)
{
    struct rlimit rl;
    rl.rlim_cur = 64 * 1024 * 1024;
    rl.rlim_max = 64 * 1024 * 1024;

    if (setrlimit(RLIMIT_STACK, &rl) != 0)
        perror("setrlimit failed");

    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    if (cmd.isSet("senders-k"))
    {
        perfSendersK<PerfKind::Sh, ELPSIReceiver, ELPSISender>(cmd, "ELPsi");
        return;
    }

    u64 n = cmd.getOr("n", 1ull << cmd.getOr("nn", 12));
    u64 m = cmd.getOr("m", 1ull << cmd.getOr("mm", 12));
    u64 nt = cmd.getOr("nt", 1);

    bn_t *sendSet = new bn_t[n];
    bn_t *recvSet = new bn_t[m];

    bn_t ord;
    bn_null(ord);
    bn_new(ord);
    pc_get_ord(ord);

    for (u64 i = 0; i < n; ++i)
    {
        bn_null(sendSet[i]);
        bn_new(sendSet[i]);
        bn_rand_mod(sendSet[i], ord);
    }

    for (u64 i = 0; i < m; ++i)
    {
        bn_null(recvSet[i]);
        bn_new(recvSet[i]);
        bn_rand_mod(recvSet[i], ord);
    }

    bn_free(ord);

    Timer timer, s, r;

    // AsioSocket coroutines are resumed on the io_context thread.
    // RELIC keeps thread-local state, so it is initialized on a dedicated io thread.
    boost::asio::io_context ioc;
    auto work_guard = boost::asio::make_work_guard(ioc);

    std::exception_ptr iosException;
    std::thread iosThread([&]() {
        if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        {
            iosException = std::make_exception_ptr(
                std::runtime_error("RELIC init in IO thread failed"));
            return;
        }
        ioc.run();
        core_clean();
    });

    auto sockets = makeSocketPair(ioc, cmd.getOr<unsigned>("port", 1212));

    ELPSIReceiver recver;
    ELPSISender sender;

    block commonSeed = oc::toBlock(42, 42);
    bool trap = cmd.isSet("trapdoor");
    recver.init(n, m, 40, commonSeed, nt, trap);
    sender.init(n, m, 40, commonSeed, nt, trap);

    recver.setTimer(r);
    sender.setTimer(s);

    timer.setTimePoint("start");
    s.setTimePoint("start");
    r.setTimePoint("start");

    auto result = macoro::sync_wait(macoro::when_all_ready(
        recver.run(recvSet, sockets[0]),
        sender.run(sendSet, sockets[1])
    ));
    std::get<0>(result).result();
    std::get<1>(result).result();

    timer.setTimePoint("end");

    work_guard.reset();
    iosThread.join();
    if (iosException)
        std::rethrow_exception(iosException);

    u64 interSize = recver.mIntersection.size();
    u64 total_bytes = sockets[0].bytesSent() + sockets[1].bytesSent();

    std::cout << "\nELPsi Performance Test Results:\n";
    std::cout << "Trapdoor: " << (trap ? "yes" : "no") << "\n";
    std::cout << "Sender size: " << n << " (OKVS: " << sender.mOkvsSize << ")"
              << ", Receiver size: " << m << "\n";
    std::cout << "Intersection size: " << interSize << "\n";
    std::cout << "Total Comm  = " << (double)total_bytes / (1 << 20) << " MB\n";
    std::cout << timer << "\n";
    std::cout << "Sender Timer:\n" << s << "\nReceiver Timer:\n" << r << "\n";

    for (u64 i = 0; i < n; ++i)
        bn_free(sendSet[i]);
    for (u64 i = 0; i < m; ++i)
        bn_free(recvSet[i]);

    delete[] sendSet;
    delete[] recvSet;
}
