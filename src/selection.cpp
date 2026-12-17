#include "selection.hpp"

#include <stdio.h>

namespace wpad {
    using astia::usz;
    namespace {
        void ssid_text(const astia_wifi_bss& row, char* out, usz capacity) {
            const usz length =
                row.ssid_length < capacity - 1 ? row.ssid_length : capacity - 1;

            for (usz index = 0; index < length; ++index) {
                out[index] = static_cast<char>(row.ssid[index]);
            }

            out[length] = '\0';
        }
    } // namespace

    bool select_network(const config& known, astia::span<const astia_wifi_bss> rows,
                        astia::u32 radio, selected_network& out) {
        bool found = false;

        for (usz index = 0; index < rows.size(); ++index) {
            const astia_wifi_bss& row = rows[index];

            char ssid[config_ssid_max + 1];

            ssid_text(row, ssid, sizeof ssid);

            const known_network* entry = find_network(known, ssid);
            if (entry == nullptr)
                continue;

            // A keyed network must not be matched to an open BSS (and an open
            // network is not matched to a keyed one): astia_wifi_bss::cipher
            // is zero for open BSSes.
            const bool network_needs_key = entry->passphrase[0] != '\0';

            if (network_needs_key != (row.cipher != 0))
                continue;

            if (found && row.signal <= out.signal)
                continue;

            out.index       = radio;
            out.ssid_length = row.ssid_length;
            out.signal      = row.signal;

            for (usz byte = 0; byte < sizeof out.ssid; ++byte) {
                out.ssid[byte] = byte < row.ssid_length ? row.ssid[byte] : 0;
            }

            usz pass_at = 0;

            while (entry->passphrase[pass_at] != '\0') {
                out.passphrase[pass_at] = entry->passphrase[pass_at];

                ++pass_at;
            }

            out.passphrase[pass_at] = '\0';
            found                   = true;
        }

        return found;
    }

    astia::usz format_bss(const astia_wifi_bss& row, char* out, astia::usz capacity) {
        if (out == nullptr || capacity == 0)
            return 0;

        astia::usz position = 0;

        for (astia::usz index = 0; index < row.ssid_length && position + 1 < capacity;
             ++index) {
            const char value = static_cast<char>(row.ssid[index]);

            out[position++] = value >= 0x20 && value < 0x7f ? value : '?';
        }

        const int written =
            snprintf(out + position, capacity - position, "|%d|%u|%u",
                     static_cast<int>(row.signal), static_cast<unsigned>(row.channel),
                     static_cast<unsigned>(row.cipher));
        if (written > 0) {
            const astia::usz available = capacity - position;

            position += static_cast<astia::usz>(written) < available
                            ? static_cast<astia::usz>(written)
                            : available - 1;
        }

        return position;
    }
} // namespace wpad
