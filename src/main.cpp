#include <astia/api/wifi.h>

#include "handshake.hpp"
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

    /// Install the pairwise TK and the group key from the completed
    /// handshake.
    bool install_keys(wpad::netlink& link, astia::u32 index,
                      const astia::wifi::handshake& supplicant) {
        astia_wifi_key request{};

        request.index  = index;
        request.kind   = ASTIA_WIFI_KEY_PAIRWISE;
        request.length = 16;

        const astia::u8* tk = supplicant.ptk() + astia::wifi::tk_offset;

        for (astia::usz i = 0; i < 16; ++i) {
            request.key[i] = tk[i];
        }

        if (!link.send(ASTIA_NL_WIFI_SET_KEY, body_of(&request, sizeof request)))
            return false;

        request        = {};
        request.index  = index;
        request.kind   = ASTIA_WIFI_KEY_GROUP;
        request.length = static_cast<astia::u8>(supplicant.gtk().size());

        for (astia::usz i = 0; i < supplicant.gtk().size(); ++i) {
            request.key[i] = supplicant.gtk()[i];
        }

        return link.send(ASTIA_NL_WIFI_SET_KEY, body_of(&request, sizeof request));
    }

    /// Drive the four-way handshake against the driver's AP simulation.
    int run_handshake(wpad::netlink& link, astia::u32 index, const char* ssid,
                      const char* passphrase) {
        astia::u8 pmk[astia::wifi::pmk_bytes];

        if (!astia::wifi::derive_pmk(
                astia::span<const astia::u8>(
                    reinterpret_cast<const astia::u8*>(passphrase), strlen(passphrase)),
                astia::span<const astia::u8>(reinterpret_cast<const astia::u8*>(ssid),
                                             strlen(ssid)),
                pmk)) {
            printf("wpad: pmk failed\n");

            return 2;
        }

        // Events are delivered to a separate socket: the sender's socket
        // lock is held while the driver emits, so the same socket cannot
        // receive its own event.
        wpad::netlink events;

        if (!events.open() ||
            !events.subscribe(astia::u32{1} << ASTIA_WIFI_EAPOL_GROUP)) {
            printf("wpad: event socket failed\n");

            return 1;
        }

        printf("wpad: event socket ready\n");

        astia::wifi::handshake supplicant;

        const astia::u8 sta[6]   = {0x02, 0, 0, 0, 0, 0x10};
        const astia::u8 bssid[6] = {0x02, 0, 0, 0, 0, 0x02};
        astia::u8       snonce[astia::wifi::snonce_bytes];

        // TODO: a real random nonce once the ABI exposes entropy.
        for (astia::usz i = 0; i < sizeof snonce; ++i) {
            snonce[i] = static_cast<astia::u8>(i * 7 + 3);
        }

        supplicant.begin(pmk, astia::span<const astia::u8>(sta, 6),
                         astia::span<const astia::u8>(bssid, 6), snonce);

        astia_wifi_connect request{};

        if (!wpad::make_connect(index, ssid, passphrase, request))
            return 2;

        if (!link.send(ASTIA_NL_WIFI_CONNECT, body_of(&request, sizeof request))) {
            printf("wpad: connect send failed\n");

            return 1;
        }

        printf("wpad: connect sent\n");

        astia::u8 reply[astia::wifi::eapol_frame_max];

        for (int attempts = 0; attempts < 64; ++attempts) {
            astia::u8      buffer[1024];
            astia_nlmsghdr header{};

            if (!events.receive(buffer, sizeof buffer, header)) {
                printf("wpad: receive failed\n");

                return 1;
            }

            const astia::usz body_length = header.length - sizeof header;

            printf("wpad: msg type=%x len=%u\n", static_cast<unsigned>(header.type),
                   static_cast<unsigned>(header.length));

            if (header.type == ASTIA_NLMSG_ERROR) {
                astia_nlmsgerr error{};

                if (body_length >= sizeof error)
                    memcpy(&error, buffer + sizeof header, sizeof error);

                if (error.error != 0)
                    return 1;

                continue;
            }

            if (header.type != ASTIA_NL_WIFI_EAPOL ||
                body_length < sizeof(astia_wifi_eapol))
                continue;

            astia_wifi_eapol message{};

            memcpy(&message, buffer + sizeof header, sizeof message);

            const astia::usz reply_length = supplicant.receive(
                astia::span<const astia::u8>(message.frame, message.length), reply,
                sizeof reply);
            if (reply_length != 0) {
                astia_wifi_eapol out{};

                out.index  = index;
                out.length = static_cast<astia::u16>(reply_length);

                memcpy(out.frame, reply, reply_length);

                if (!link.send(ASTIA_NL_WIFI_EAPOL_SEND, body_of(&out, sizeof out)))
                    return 1;
            }

            if (supplicant.step() == astia::wifi::handshake_step::complete) {
                printf("wpad: handshake complete keys=%d\n",
                       install_keys(link, index, supplicant) ? 1 : 0);

                return 0;
            }
        }

        printf("wpad: handshake did not complete\n");

        return 1;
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

        return run_handshake(link, index, argv[3], argv[4]);
    }

    usage();

    return 2;
}
