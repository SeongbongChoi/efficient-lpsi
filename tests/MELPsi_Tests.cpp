#include "MELPsi_Tests.h"
#include "volePSI/MELPsi.h"

#include <sys/resource.h>
#include <thread>
#include "cryptoTools/Common/Timer.h"
#include "coproto/Socket/LocalAsyncSock.h"
#include "Common.h"
#include "SocketPair.h"
#include "PerfSenders.h"

using namespace volePSI;
using coproto::LocalAsyncSocket;

namespace
{
    // sender: x_i = i + 1, except x_i = i + n + 1000 where !inter(i)
    // receiver: y_j = j + 1
    template <typename Inter>
    u64 runMELpsi(u64 n, u64 m, Inter inter)
    {
        if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
            throw std::runtime_error("RELIC init failed");

        std::vector<bn_t> sendSet(n), recvSet(m);
        for (u64 i = 0; i < n; ++i)
        {
            bn_null(sendSet[i]);
            bn_new(sendSet[i]);
            bn_set_dig(sendSet[i], inter(i) ? i + 1 : i + n + 1000);
        }
        for (u64 i = 0; i < m; ++i)
        {
            bn_null(recvSet[i]);
            bn_new(recvSet[i]);
            bn_set_dig(recvSet[i], i + 1);
        }

        auto sockets = LocalAsyncSocket::makePair();

        MELPSIReceiver recver;
        MELPSISender sender;

        block commonSeed = oc::toBlock(42, 42);
        recver.init(n, m, 40, commonSeed, 1);
        sender.init(n, m, 40, commonSeed, 1);

        auto p0 = recver.run(recvSet.data(), sockets[0]);
        auto p1 = sender.run(sendSet.data(), sockets[1]);
        eval(p0, p1);

        for (auto &x : sendSet)
            bn_free(x);
        for (auto &y : recvSet)
            bn_free(y);

        return recver.mIntersection.size();
    }

    u64 sizeN(const oc::CLP &cmd) { return cmd.getOr("n", 1ull << cmd.getOr("nn", 8)); }
    u64 sizeM(const oc::CLP &cmd) { return cmd.getOr("m", 1ull << cmd.getOr("mm", 8)); }
}

void MELPsi_empty_test(const oc::CLP &cmd)
{
    u64 n = sizeN(cmd), m = sizeM(cmd);
    if (runMELpsi(n, m, [](u64) { return false; }) != 0)
        throw RTE_LOC;
}

void MELPsi_partial_test(const oc::CLP &cmd)
{
    u64 n = sizeN(cmd), m = sizeM(cmd);
    u64 exp = 0;
    for (u64 i = 0; i < n; ++i)
        exp += (i % 2 == 0 && i < m);
    if (runMELpsi(n, m, [](u64 i) { return i % 2 == 0; }) != exp)
        throw RTE_LOC;
}

void MELPsi_full_test(const oc::CLP &cmd)
{
    u64 n = sizeN(cmd), m = sizeM(cmd);
    if (runMELpsi(n, m, [](u64) { return true; }) != std::min(n, m))
        throw RTE_LOC;
}

void MELPsi_abort_test(const oc::CLP &cmd)
{
    if (core_init() != RLC_OK || pc_param_set_any() != RLC_OK)
        throw std::runtime_error("RELIC init failed");

    u64 m = cmd.getOr("m", 1ull << cmd.getOr("mm", 4));

    std::vector<bn_t> recvSet(m);
    for (u64 i = 0; i < m; ++i)
    {
        bn_null(recvSet[i]);
        bn_new(recvSet[i]);
        bn_set_dig(recvSet[i], i + 1);
    }

    MELPSIReceiver recver;
    MELPSISender sender;
    block seed = oc::toBlock(42, 42);
    recver.init(4, m, 40, seed, 1);
    sender.init(4, m, 40, seed, 1);

    std::vector<g2_t> Q(m + 1);
    for (auto &q : Q)
    {
        g2_null(q);
        g2_new(q);
    }
    g2_t Q0, bad;
    bn_t r;
    g2_null(Q0); g2_new(Q0);
    g2_null(bad); g2_new(bad);
    bn_null(r); bn_new(r);

    if (recver.cp_pbpsi_ask(Q.data(), Q0, r, recvSet.data()) != RLC_OK)
        throw RTE_LOC;
    if (!sender.cp_pbpsi_check(Q[0], Q0))
        throw RTE_LOC;

    g2_set_infty(bad);
    if (sender.cp_pbpsi_check(bad, Q0) || sender.cp_pbpsi_check(Q[0], bad))
        throw RTE_LOC;

    // semi-honest style message: Q_0 = Q
    if (sender.cp_pbpsi_check(Q[0], Q[0]))
        throw RTE_LOC;

    g2_rand(bad);
    if (sender.cp_pbpsi_check(Q[0], bad))
        throw RTE_LOC;

    for (auto &q : Q)
        g2_free(q);
    g2_free(Q0);
    g2_free(bad);
    bn_free(r);
    for (auto &y : recvSet)
        bn_free(y);
}

void MELPsi_perf_test(const oc::CLP &cmd)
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
        perfSendersK<PerfKind::Mal, MELPSIReceiver, MELPSISender>(cmd, "MELPsi");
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

    oc::Timer timer, s, r;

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

    MELPSIReceiver recver;
    MELPSISender sender;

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

    std::cout << "\nMELPsi Performance Test Results:\n";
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
