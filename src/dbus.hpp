#pragma once

#include <astia/common.hpp>

namespace wpad {
    /// Serve org.astia.wpad on the system bus until it goes away.
    int serve_dbus();

    /// Call a method on a running instance and print the reply.
    /// `method` is "Ping", "Connect" or "Disconnect".
    int call_dbus(const char* method, astia::u32 index, const char* ssid,
                  const char* passphrase);

    /// Exercise DBusMessage argument marshalling in isolation.
    int dbus_selftest();
} // namespace wpad
