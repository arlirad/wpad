#include "requests.hpp"

namespace wpad {
    namespace {
        bool copy_text(const char* source, char* destination, astia::usz capacity,
                       astia::u8& length) {
            length = 0;

            if (source == nullptr)
                return true;

            while (source[length] != '\0') {
                if (length == capacity)
                    return false;

                destination[length] = source[length];

                ++length;
            }

            return true;
        }
    } // namespace

    astia_wifi_interface make_interface(astia::u32 index) {
        astia_wifi_interface value{};

        value.index = index;

        return value;
    }

    bool make_connect(astia::u32 index, const char* ssid, const char* passphrase,
                      astia_wifi_connect& out) {
        out = {};

        out.index = index;

        if (!copy_text(ssid, out.ssid, ASTIA_WIFI_SSID_MAX, out.ssid_length))
            return false;

        if (!copy_text(passphrase, out.passphrase, ASTIA_WIFI_PASSPHRASE_MAX,
                       out.passphrase_length))
            return false;

        return out.ssid_length != 0;
    }

    bool make_ap(astia::u32 index, const char* ssid, const char* passphrase,
                 astia::u16 channel, astia_wifi_ap& out) {
        out = {};

        out.index   = index;
        out.channel = channel;

        if (!copy_text(ssid, out.ssid, ASTIA_WIFI_SSID_MAX, out.ssid_length))
            return false;

        if (!copy_text(passphrase, out.passphrase, ASTIA_WIFI_PASSPHRASE_MAX,
                       out.passphrase_length))
            return false;

        return out.ssid_length != 0 && channel != 0;
    }
} // namespace wpad
