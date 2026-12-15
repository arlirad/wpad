#pragma once

#include <astia/api/wifi.h>
#include <astia/common.hpp>

namespace wpad {
    /// Body of ASTIA_NL_WIFI_SCAN / _DISCONNECT.
    astia_wifi_interface make_interface(astia::u32 index);

    /// Body of ASTIA_NL_WIFI_CONNECT.  False when the SSID or passphrase does
    /// not fit the ABI (empty passphrase means an open network).
    bool make_connect(astia::u32 index, const char* ssid, const char* passphrase,
                      astia_wifi_connect& out);
} // namespace wpad
