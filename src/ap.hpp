#pragma once

#include <astia/common.hpp>

namespace wpad {
    /// Start an AP and serve its authenticator until the process is killed.
    int serve_ap(astia::u32 index, const char* ssid, const char* passphrase,
                 astia::u16 channel);
} // namespace wpad
