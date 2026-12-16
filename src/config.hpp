#pragma once

#include <astia/common.hpp>
#include <astia/span.hpp>

namespace wpad {
    inline constexpr astia::usz network_max           = 8;
    inline constexpr astia::usz config_ssid_max       = 32;
    inline constexpr astia::usz config_passphrase_max = 64;

    struct known_network {
        char ssid[config_ssid_max + 1]{};
        char passphrase[config_passphrase_max + 1]{};
    };

    struct config {
        known_network networks[network_max];
        astia::usz    count = 0;
    };

    /// Parse "network <ssid> <passphrase>" lines.  Empty lines and lines
    /// starting with '#' are ignored.  False on a malformed line or when the
    /// table is full.
    bool parse_config(const char* text, config& out);

    /// The entry for `ssid`, or null.
    const known_network* find_network(const config& value, const char* ssid);
} // namespace wpad
