#include <astia/api/wifi.h>

#include "ap.hpp"
#include "config.hpp"
#include "connect.hpp"
#include "daemon.hpp"
#include "dbus.hpp"
#include "netlink.hpp"
#include "requests.hpp"
#include "selection.hpp"
#include "wpa2.hpp"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace {
    astia::span<const astia::u8> body_of(const void* value, astia::usz length) {
        return astia::span<const astia::u8>(static_cast<const astia::u8*>(value), length);
    }

    int print_device(void*, const astia_nlmsghdr&, astia::span<const astia::u8> body) {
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

    int print_bss(void*, const astia_nlmsghdr&, astia::span<const astia::u8> body) {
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
               "       wpad results [ifindex]\n"
               "       wpad connect <ifindex> <ssid> [passphrase]\n"
               "       wpad ap <ifindex> <ssid> [passphrase] [channel]\n"
               "       wpad ap-serve <ifindex> <ssid> [passphrase] [channel]\n"
               "       wpad disconnect <ifindex>\n"
               "       wpad handshake <ifindex> <ssid> <passphrase>\n");
    }
} // namespace

struct device_collector {
    astia::u32 index = 0;
    bool       found = false;
};

int collect_device(void*                        context, const astia_nlmsghdr&,
                   astia::span<const astia::u8> body) {
    auto& collector = *static_cast<device_collector*>(context);

    if (collector.found || body.size() < sizeof(astia_wifi_device))
        return 0;

    astia_wifi_device row{};

    memcpy(&row, body.data(), sizeof row);

    collector.index = row.index;
    collector.found = true;

    return 0;
}

struct scan_collector {
    static constexpr astia::usz capacity = 32;

    astia_wifi_bss rows[capacity];
    astia::usz     count = 0;
};

int collect_bss(void* context, const astia_nlmsghdr&, astia::span<const astia::u8> body) {
    auto& collector = *static_cast<scan_collector*>(context);

    if (collector.count == scan_collector::capacity ||
        body.size() < sizeof(astia_wifi_bss))
        return 0;

    memcpy(&collector.rows[collector.count], body.data(), sizeof(astia_wifi_bss));
    ++collector.count;

    return 0;
}

int read_text_file(const char* path, char* out, astia::usz capacity) {
    const int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;

    const long length = read(fd, out, capacity - 1);

    close(fd);

    if (length < 0)
        return -1;

    out[length] = '\0';

    return static_cast<int>(length);
}

/// Scan, pick the strongest known network and connect to it.
int run_auto(wpad::netlink& link, const char* config_path) {
    char text[1024]{};

    if (read_text_file(config_path, text, sizeof text) < 0) {
        printf("wpad: cannot read %s\n", config_path);

        return 1;
    }

    wpad::config known;

    if (!wpad::parse_config(text, known)) {
        printf("wpad: bad config %s\n", config_path);

        return 1;
    }

    device_collector devices;

    if (link.dump(ASTIA_NL_WIFI_GET_DEVICES, collect_device, &devices) != 0 ||
        !devices.found) {
        printf("wpad: no wifi device\n");

        return 1;
    }

    const astia_wifi_interface interface = wpad::make_interface(devices.index);

    if (!link.send(ASTIA_NL_WIFI_SCAN, body_of(&interface, sizeof interface)))
        return 1;

    (void) link.expect_ack();

    scan_collector scanned;

    if (link.dump(ASTIA_NL_WIFI_GET_SCAN, collect_bss, &scanned,
                  body_of(&interface, sizeof interface)) != 0)
        return 1;

    wpad::selected_network chosen;

    if (!wpad::select_network(
            known, astia::span<const astia_wifi_bss>(scanned.rows, scanned.count),
            devices.index, chosen)) {
        printf("wpad: no known network in range\n");

        return 1;
    }

    char ssid[ASTIA_WIFI_SSID_MAX + 1]{};

    for (astia::usz index = 0; index < chosen.ssid_length; ++index) {
        ssid[index] = static_cast<char>(chosen.ssid[index]);
    }

    printf("wpad: connecting to %s\n", ssid);

    return wpad::connect_network(link, chosen.index, ssid, chosen.passphrase);
}

int main(int argc, char** argv) {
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

    if (strcmp(command, "auto") == 0 && argc >= 3)
        return run_auto(link, argv[2]);

    if (strcmp(command, "results") == 0) {
        astia::u32 index = 0;

        if (argc >= 3 && !parse_index(argv[2], index))
            return 2;

        const astia_wifi_interface request = wpad::make_interface(index);

        return link.dump(ASTIA_NL_WIFI_GET_SCAN, print_bss, nullptr,
                         body_of(&request, sizeof request)) == 0
                   ? 0
                   : 1;
    }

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

    if (strcmp(command, "ap") == 0 && argc >= 4) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        const astia::u16 channel =
            argc >= 6 ? static_cast<astia::u16>(strtoul(argv[5], nullptr, 10)) : 6;

        astia_wifi_ap request{};

        if (!wpad::make_ap(index, argv[3], argc >= 5 ? argv[4] : nullptr, channel,
                           request)) {
            printf("wpad: invalid ssid or passphrase\n");

            return 2;
        }

        if (!link.send(ASTIA_NL_WIFI_START_AP, body_of(&request, sizeof request))) {
            printf("wpad: start ap send failed\n");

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

        if (strcmp(argv[2], "status") == 0)
            return wpad::call_dbus("Status", 0, "", "");

        if (strcmp(argv[2], "scan") == 0 && argc >= 4) {
            astia::u32 index = 0;

            if (!parse_index(argv[3], index))
                return 2;

            return wpad::call_dbus("Scan", index, "", "");
        }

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

    if (strcmp(command, "ap-serve") == 0 && argc >= 4) {
        astia::u32 index = 0;

        if (!parse_index(argv[2], index))
            return 2;

        const astia::u16 channel =
            argc >= 6 ? static_cast<astia::u16>(strtoul(argv[5], nullptr, 10)) : 6;

        return wpad::serve_ap(index, argv[3], argc >= 5 ? argv[4] : nullptr, channel);
    }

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
