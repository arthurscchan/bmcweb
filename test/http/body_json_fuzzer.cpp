// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors

// Fuzzer for the request-body JSON parser used by every JSON-carrying
// Redfish request.
//
// Threat model: the raw request body of any POST/PUT/PATCH is fully
// attacker-controlled, and parseStringAsJson is bmcweb's single entry
// point for turning it into JSON. On top of the third-party JSON parser it
// layers bmcweb's own resource limits - a 1MB body cap and the
// BmcwebSaxParse SAX handler enforcing maxDepth (10) and maxValues (5000)
// - which are security boundaries against parsing-based denial of service.
// This harness feeds fuzz bytes through that exact entry point so the
// cap-accounting logic (depth increment/decrement pairs, per-value
// counters) and its interaction with the SAX event stream are exercised
// on attacker-shaped input. parseRequestAsJson is a thin wrapper over
// this (content-type check + call), so it is not fuzzed separately.

#include "http/parsing.hpp"
#include "logging.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

extern "C"
{
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    crow::getBmcwebCurrentLoggingLevel() = crow::LogLevel::Disabled;

    if (size == 0)
    {
        return 0;
    }

    std::string_view body(reinterpret_cast<const char*>(data), size);
    std::optional<nlohmann::json> parsed = parseStringAsJson(body);
    if (parsed)
    {
        // Touch the result so downstream shape handling is exercised too.
        (void)parsed->is_structured();
    }

    return 0;
}
} // extern "C"
