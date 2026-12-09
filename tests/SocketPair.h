#pragma once

#include "coproto/Socket/AsioSocket.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"

#include <string>

namespace
{
    // AsioSocket::makePair(ioc) on localhost:<port>
    inline std::array<coproto::AsioSocket, 2> makeSocketPair(boost::asio::io_context &ioc, unsigned port)
    {
        if (port == 1212)
            return coproto::AsioSocket::makePair(ioc);

        std::string address = "localhost:" + std::to_string(port);
        auto r = macoro::sync_wait(macoro::when_all_ready(
            macoro::make_task(coproto::AsioAcceptor(address, ioc)),
            macoro::make_task(coproto::AsioConnect(address, ioc))));
        return {std::get<0>(r).result(), std::get<1>(r).result()};
    }
}
