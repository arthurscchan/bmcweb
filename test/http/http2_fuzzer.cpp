// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors

// Fuzzer for the bmcweb HTTP/2 connection layer.
//
// Threat model: an attacker fully controls the HTTP/2 byte stream a client
// sends after the connection preface: frame headers, stream IDs, HPACK
// header blocks (:method/:path/...), and DATA payloads. In production these
// bytes arrive over TLS with ALPN "h2" or via an h2c upgrade; the nghttp2
// session and HTTP2Connection translate them into crow requests that are
// routed into the full bmcweb App. Real bugs would be memory-safety or
// state-machine defects in HTTP2Connection/nghttp2 adapter handling, or
// crashes while routing h2-specific request shapes.
//
// The fixed client preface (magic string + SETTINGS frame) is written by
// the harness: every real client sends it, but coverage-guided mutation
// cannot discover a 24-byte magic string, and the h2c upgrade path needs an
// exact header set. The fuzz input is the remainder of the client's frame
// stream.

#include "app.hpp"
#include "async_resp.hpp"
#include "http/http2_connection.hpp"
#include "http/http_request.hpp"
#include "http/http_response.hpp"
#include "http_connect_types.hpp"
#include "logging.hpp"
#include "redfish.hpp"
#include "test_stream.hpp"

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

struct FuzzHandler
{
    App app;
    redfish::RedfishService redfishService;
    FuzzHandler() : redfishService(app)
    {
        redfishService.validate();
    }

    void handle(const std::shared_ptr<crow::Request>& req,
                const std::shared_ptr<bmcweb::AsyncResp>& asyncResp)
    {
        app.handle(req, asyncResp);
    }
};

std::string fuzzDateStr()
{
    return "FuzzTime";
}

void runUntilDone(boost::asio::io_context& io, crow::TestStream& clientSide)
{
    bool closed = false;
    while (true)
    {
        size_t numberRun = io.poll_one();
        if (numberRun > 0)
        {
            continue;
        }
        // If we've run out of work to do, close the connection and see if
        // more work happens before we consider this done.
        if (!closed)
        {
            clientSide.close();
            closed = true;
            continue;
        }

        break;
    }
}

extern "C"
{
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Set the logging level to error. If the code is correct, this should
    // never log anything.
    crow::getBmcwebCurrentLoggingLevel() = crow::LogLevel::Error;
    boost::asio::io_context io;

    crow::TestStream serverSide(io);
    crow::TestStream clientSide(io);
    serverSide.connect(clientSide);

    if (size == 0)
    {
        return 0;
    }

    // The client connection preface: fixed magic string + empty SETTINGS
    // frame, written by the harness on every iteration.
    using namespace std::string_view_literals;
    static constexpr std::string_view preface =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"sv;
    clientSide.write_some(boost::asio::buffer(preface));
    clientSide.write_some(boost::asio::buffer(data, size));

    FuzzHandler handler;
    std::function<std::string()> date(&fuzzDateStr);

    boost::asio::ssl::context ctx{boost::asio::ssl::context::tls};

    auto conn =
        std::make_shared<crow::HTTP2Connection<crow::TestStream, FuzzHandler>>(
            boost::asio::ssl::stream<crow::TestStream>(std::move(serverSide),
                                                       ctx),
            &handler, date, crow::HttpType::BOTH, nullptr,
            boost::asio::ip::address());
    conn->start();

    runUntilDone(io, clientSide);

    return 0;
}
} // extern "C"
