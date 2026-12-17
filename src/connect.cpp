#include "connect.hpp"

#include <astia/api/wifi.h>

#include "handshake.hpp"
#include "random.hpp"
#include "requests.hpp"
#include "wpa2.hpp"

#include <stdio.h>
#include <string.h>

namespace wpad {
    namespace {
        astia::span<const astia::u8> body_of(const void* value, astia::usz length) {
            return astia::span<const astia::u8>(static_cast<const astia::u8*>(value),
                                                length);
        }

        /// Install the pairwise TK and the group key from the completed
        /// handshake.
        bool install_keys(netlink& link, astia::u32 index,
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
    } // namespace

    int connect_network(netlink& link, astia::u32 index, const char* ssid,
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
        netlink events;

        if (!events.open() ||
            !events.subscribe(astia::u32{1} << ASTIA_WIFI_EAPOL_GROUP)) {
            printf("wpad: event socket failed\n");

            return 1;
        }

        astia::wifi::handshake supplicant;

        astia::u8       sta[6]   = {0x02, 0, 0, 0, 0, 0x10};
        const astia::u8 bssid[6] = {0x02, 0, 0, 0, 0, 0x02};
        astia::u8       snonce[astia::wifi::snonce_bytes];

        bool begun = false;

        if (!random_bytes(astia::span<astia::u8>(snonce, sizeof snonce))) {
            printf("wpad: nonce failed\n");

            return 1;
        }

        astia_wifi_connect request{};

        if (!make_connect(index, ssid, passphrase, request))
            return 2;

        if (!link.send(ASTIA_NL_WIFI_CONNECT, body_of(&request, sizeof request))) {
            printf("wpad: connect send failed\n");

            return 1;
        }

        astia::u8 reply[astia::wifi::eapol_frame_max];

        for (int attempts = 0; attempts < 64; ++attempts) {
            astia::u8      buffer[1024];
            astia_nlmsghdr header{};

            if (!events.receive(buffer, sizeof buffer, header)) {
                printf("wpad: receive failed\n");

                return 1;
            }

            const astia::usz body_length = header.length - sizeof header;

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

            if (!begun) {
                // The driver knows the associated station address; take it
                // from the first EAPOL message instead of guessing.
                bool addressed = false;

                for (astia::usz byte = 0; byte < sizeof sta; ++byte) {
                    addressed = addressed || message.address[byte] != 0;
                }

                if (addressed) {
                    for (astia::usz byte = 0; byte < sizeof sta; ++byte) {
                        sta[byte] = message.address[byte];
                    }
                }

                supplicant.begin(pmk, astia::span<const astia::u8>(sta, 6),
                                 astia::span<const astia::u8>(bssid, 6), snonce);

                begun = true;
            }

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
} // namespace wpad
