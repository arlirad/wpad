#pragma once

#include <astia/common.hpp>

#include "netlink.hpp"

namespace wpad {
    /// Connect, run the four-way handshake and install the pairwise and
    /// group keys.  Returns 0 on success, a positive CLI status otherwise.
    int connect_network(netlink& link, astia::u32 index, const char* ssid,
                        const char* passphrase);
} // namespace wpad
