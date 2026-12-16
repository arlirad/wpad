#pragma once

#include <astia/api/wifi.h>
#include <astia/common.hpp>
#include <astia/span.hpp>

#include "config.hpp"

namespace wpad {
    struct selected_network {
        astia::u32 index      = 0;
        astia::u8  ssid[config_ssid_max]{};
        astia::u8  ssid_length = 0;
        char       passphrase[config_passphrase_max + 1]{};
        astia::i16 signal = 0;
    };

    /// Pick the strongest scanned BSS whose SSID is a known network.
    /// `radio` is the interface index the rows belong to.
    bool select_network(const config& known,
                        astia::span<const astia_wifi_bss> rows,
                        astia::u32 radio, selected_network& out);
} // namespace wpad
