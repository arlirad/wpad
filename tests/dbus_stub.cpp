#include "dbus.hpp"

namespace wpad {
    /// The host build has no system bus.
    int serve_dbus() {
        return 1;
    }

    int call_dbus(const char*, astia::u32, const char*, const char*) {
        return 1;
    }

    int dbus_selftest() {
        return 1;
    }
} // namespace wpad
