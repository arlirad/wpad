#include <astia/api/wifi.h>

#include "connect.hpp"
#include "daemon.hpp"
#include "dbus.hpp"
#include "netlink.hpp"
#include "requests.hpp"
#include "wpa2.hpp"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
    astia::span<const astia::u8> body_of(const void* value, astia::usz length) {
        return astia::span<const astia::u8>(static_cast<const astia::u8*>(value), length);
    }

    int print_device(const astia_nlmsghdr&, astia::span<const astia::u8> body) {
        if (body.size() < sizeof(astia_wifi_device))
            return 0;

        astia_wifi_device row{};

        memcpy(&row, body.data(), sizeof row);

        char name[ASTIA_WIFI_NAME_MAX + 1]{};

        for (astia::u8 index = 0; index < row.name_length; ++index) {
            name[index] = row.name[index];
        }

        printf("%u %s %s\n", static_cast<unsigned>(row.index), name,
               row.connected != 0 ? "connected" : "disconnected");

        return 0;
    }

    int print_bss(const astia_nlmsghdr&, astia::span<const astia::u8> body) {
        if (body.size() < sizeof(astia_wifi_bss))
            return 0;

        astia_wifi_bss row{};

        memcpy(&row, body.data(), sizeof row);

        char ssid[ASTIA_WIFI_SSID_MAX + 1]{};

        for (astia::u8 index = 0; index < row.ssid_length; ++index) {
            ssid[index] = row.ssid[index];
        }

        printf("%s ch%u %d dBm %s\n", ssid, static_cast<unsigned>(row.channel),
               static_cast<int>(row.signal),
               row.cipher == ASTIA_WIFI_CIPHER_WPA2_PSK ? "wpa2" : "open");

        return 0;
    }

    bool parse_index(const char* text, astia::u32& out) {
        if (text == nullptr || *text == '\0')
            return false;

        char* end = nullptr;

        const unsigned long value = strtoul(text, &end, 10);

        if (end == text || *end != '\0')
            return false;

        out = static_cast<astia::u32>(value);

        return true;
    }

    void usage() {
        printf("usage: wpad list\n"
               "       wpad scan <ifindex>\n"
               "       wpad results\n"
               "       wpad connect <ifindex> <ssid> [passphrase]\n"
               "       wpad disconnect <ifindex>\n"
               "       wpad handshake <ifindex> <ssid> <passphrase>\n");
    }
} // namespace

int main(int argc, char** argv) {
    printf("wpad: main argc=%d\n", argc);

    if (argc < 2) {
        usage();

        return 2;
    }

    wpad::netlink link;

    if (!link.open()) {
        printf("wpad: cannot open netlink socket\n");

        return 1;
    }

    const char* command = argv[1];

    if (strcmp(command, "list") == 0)
        return link.dump(ASTIA_NL_WIFI_GET_DEVICES, print_device) == 0 ? 0 : 1;

    if (strcmp(command, "results") == 0)
        return link.dump(ASTIA_NL_WIFI_GET_SCAN, print_bss) == 0 ? 0 : 1;

    if (strcmp(command, "scan") == 0 && argc >= 3) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        const astia_wifi_interface request = wpad::make_interface(index);

        if (!link.send(ASTIA_NL_WIFI_SCAN, body_of(&request, sizeof request)))
            return 1;

        return link.expect_ack() == 0 ? 0 : 1;
    }

    if (strcmp(command, "disconnect") == 0 && argc >= 3) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        const astia_wifi_interface request = wpad::make_interface(index);

        if (!link.send(ASTIA_NL_WIFI_DISCONNECT, body_of(&request, sizeof request)))
            return 1;

        return link.expect_ack() == 0 ? 0 : 1;
    }

    if (strcmp(command, "connect") == 0 && argc >= 4) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        astia_wifi_connect request{};

        if (!wpad::make_connect(index, argv[3], argc >= 5 ? argv[4] : nullptr, request)) {
            printf("wpad: invalid ssid or passphrase\n");

            return 2;
        }

        if (!link.send(ASTIA_NL_WIFI_CONNECT, body_of(&request, sizeof request))) {
            printf("wpad: connect send failed\n");

            return 1;
        }

        return link.expect_ack() == 0 ? 0 : 1;
    }

    if (strcmp(command, "handshake") == 0 && argc >= 5) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        return wpad::connect_network(link, index, argv[3], argv[4]);
    }

#if defined(WPAD_DBUS)
    if (strcmp(command, "dbus") == 0)
        return wpad::serve_dbus();

    if (strcmp(command, "dbus-selftest") == 0)
        return wpad::dbus_selftest();

    if (strcmp(command, "dbus-ctl") == 0 && argc >= 3) {
        if (strcmp(argv[2], "ping") == 0)
            return wpad::call_dbus("Ping", 0, "", "");

        if (strcmp(argv[2], "disconnect") == 0 && argc >= 4) {
            astia::u32 index = 0;

            if (!parse_index(argv[3], index))
                return 2;

            return wpad::call_dbus("Disconnect", index, "", "");
        }

        if (strcmp(argv[2], "connect") == 0 && argc >= 6) {
            astia::u32 index = 0;

            if (!parse_index(argv[3], index))
                return 2;

            return wpad::call_dbus("Connect", index, argv[4], argv[5]);
        }
    }
#endif

    if (strcmp(command, "serve") == 0)
        return wpad::serve(argc >= 3 ? argv[2] : wpad::control_path);

    if (strcmp(command, "ctl") == 0 && argc >= 3) {
        char line[256]{};

        astia::usz at = 0;

        for (int argument = 2; argument < argc; ++argument) {
            if (argument != 2)
                line[at++] = ' ';

            for (const char* text = argv[argument]; *text != '\0' && at + 1 < sizeof line;
                 ++text) {
                line[at++] = *text;
            }
        }

        return wpad::control(wpad::control_path, line);
    }

    usage();

    return 2;
}
