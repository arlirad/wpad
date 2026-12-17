#pragma once

#include <astia/api/wifi.h>
#include <astia/common.hpp>
#include <astia/span.hpp>

#include "config.hpp"

namespace wpad {
    struct selected_network {
        astia::u32 index = 0;
        astia::u8  ssid[config_ssid_max]{};
        astia::u8  ssid_length = 0;
        char       passphrase[config_passphrase_max + 1]{};
        astia::i16 signal = 0;
    };

    /// Pick the strongest scanned BSS whose SSID is a known network.
    /// `radio` is the interface index the rows belong to.
    bool select_network(const config& known, astia::span<const astia_wifi_bss> rows,
                        astia::u32 radio, selected_network& out);

    /// Render one scan row as "ssid|signal|channel|security" into `out`.
    /// Returns the number of bytes written without the terminator.
    astia::usz format_bss(const astia_wifi_bss& row, char* out, astia::usz capacity);
} // namespace wpad
