#include <astia/api/wifi.h>

#include "netlink.hpp"
#include "requests.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {
    astia::span<const astia::u8> body_of(const void* value, astia::usz length) {
        return astia::span<const astia::u8>(static_cast<const astia::u8*>(value), length);
    }

    int print_device(const astia_nlmsghdr&, astia::span<const astia::u8> body) {
        if (body.size() < sizeof(astia_wifi_device))
            return 0;

        astia_wifi_device row{};

        std::memcpy(&row, body.data(), sizeof row);

        char name[ASTIA_WIFI_NAME_MAX + 1]{};

        for (astia::u8 index = 0; index < row.name_length; ++index) {
            name[index] = row.name[index];
        }

        std::printf("%u %s %s\n", static_cast<unsigned>(row.index), name,
                    row.connected != 0 ? "connected" : "disconnected");

        return 0;
    }

    int print_bss(const astia_nlmsghdr&, astia::span<const astia::u8> body) {
        if (body.size() < sizeof(astia_wifi_bss))
            return 0;

        astia_wifi_bss row{};

        std::memcpy(&row, body.data(), sizeof row);

        char ssid[ASTIA_WIFI_SSID_MAX + 1]{};

        for (astia::u8 index = 0; index < row.ssid_length; ++index) {
            ssid[index] = row.ssid[index];
        }

        std::printf("%s ch%u %d dBm %s\n", ssid, static_cast<unsigned>(row.channel),
                    static_cast<int>(row.signal),
                    row.cipher == ASTIA_WIFI_CIPHER_WPA2_PSK ? "wpa2" : "open");

        return 0;
    }

    bool parse_index(const char* text, astia::u32& out) {
        if (text == nullptr || *text == '\0')
            return false;

        char* end = nullptr;

        const unsigned long value = std::strtoul(text, &end, 10);

        if (end == text || *end != '\0')
            return false;

        out = static_cast<astia::u32>(value);

        return true;
    }

    void usage() {
        std::printf("usage: wpad list\n"
                    "       wpad scan <ifindex>\n"
                    "       wpad results\n"
                    "       wpad connect <ifindex> <ssid> [passphrase]\n"
                    "       wpad disconnect <ifindex>\n");
    }
} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();

        return 2;
    }

    wpad::netlink link;

    if (!link.open()) {
        std::printf("wpad: cannot open netlink socket\n");

        return 1;
    }

    const char* command = argv[1];

    if (std::strcmp(command, "list") == 0)
        return link.dump(ASTIA_NL_WIFI_GET_DEVICES, print_device) == 0 ? 0 : 1;

    if (std::strcmp(command, "results") == 0)
        return link.dump(ASTIA_NL_WIFI_GET_SCAN, print_bss) == 0 ? 0 : 1;

    if (std::strcmp(command, "scan") == 0 && argc >= 3) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        const astia_wifi_interface request = wpad::make_interface(index);

        if (!link.send(ASTIA_NL_WIFI_SCAN, body_of(&request, sizeof request)))
            return 1;

        return link.expect_ack() == 0 ? 0 : 1;
    }

    if (std::strcmp(command, "disconnect") == 0 && argc >= 3) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        const astia_wifi_interface request = wpad::make_interface(index);

        if (!link.send(ASTIA_NL_WIFI_DISCONNECT, body_of(&request, sizeof request)))
            return 1;

        return link.expect_ack() == 0 ? 0 : 1;
    }

    if (std::strcmp(command, "connect") == 0 && argc >= 4) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        astia_wifi_connect request{};

        if (!wpad::make_connect(index, argv[3], argc >= 5 ? argv[4] : nullptr, request)) {
            std::printf("wpad: invalid ssid or passphrase\n");

            return 2;
        }

        if (!link.send(ASTIA_NL_WIFI_CONNECT, body_of(&request, sizeof request)))
            return 1;

        return link.expect_ack() == 0 ? 0 : 1;
    }

    usage();

    return 2;
}
