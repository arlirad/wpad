#include "ap.hpp"

#include <astia/api/wifi.h>

#include "handshake.hpp"
#include "netlink.hpp"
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

        bool same_address(const astia::u8* left, const astia::u8* right) {
            for (astia::usz byte = 0; byte < 6; ++byte) {
                if (left[byte] != right[byte])
                    return false;
            }

            return true;
        }

        bool send_ap_eapol(netlink& link, astia::u32 index, const astia::u8* address,
                           const astia::u8* frame, astia::usz length) {
            astia_wifi_ap_eapol message{};

            message.index  = index;
            message.length = static_cast<astia::u16>(length);

            for (astia::usz byte = 0; byte < 6; ++byte) {
                message.address[byte] = address[byte];
            }

            for (astia::usz byte = 0; byte < length && byte < ASTIA_WIFI_EAPOL_MAX;
                 ++byte) {
                message.frame[byte] = frame[byte];
            }

            return link.send(ASTIA_NL_WIFI_AP_EAPOL_SEND,
                             body_of(&message, sizeof message));
        }
    } // namespace

    int serve_ap(astia::u32 index, const char* ssid, const char* passphrase,
                 astia::u16 channel) {
        netlink link;

        if (!link.open())
            return 1;

        astia_wifi_ap request{};

        if (!make_ap(index, ssid, passphrase, channel, request)) {
            printf("wpad: invalid ssid or passphrase\n");

            return 2;
        }

        if (!link.send(ASTIA_NL_WIFI_START_AP, body_of(&request, sizeof request)) ||
            link.expect_ack() != 0) {
            printf("wpad: start ap failed\n");

            return 1;
        }

        netlink events;

        if (!events.open() ||
            !events.subscribe((astia::u32{1} << ASTIA_WIFI_EAPOL_GROUP) |
                              (astia::u32{1} << ASTIA_WIFI_STATION_GROUP))) {
            printf("wpad: event socket failed\n");

            return 1;
        }

        printf("wpad: AP %s serving\n", ssid);

        astia::u8 pmk[astia::wifi::pmk_bytes];

        if (!astia::wifi::derive_pmk(
                astia::span<const astia::u8>(
                    reinterpret_cast<const astia::u8*>(passphrase), strlen(passphrase)),
                astia::span<const astia::u8>(reinterpret_cast<const astia::u8*>(ssid),
                                             strlen(ssid)),
                pmk))
            return 2;

        ap_sessions sessions;

        while (true) {
            astia::u8      buffer[1024];
            astia_nlmsghdr header{};

            if (!events.receive(buffer, sizeof buffer, header))
                return 1;

            const astia::usz body_length = header.length - sizeof header;

            if (header.type == ASTIA_NL_WIFI_STATION &&
                body_length >= sizeof(astia_wifi_station_event)) {
                astia_wifi_station_event event{};

                memcpy(&event, buffer + sizeof header, sizeof event);

                if ((event.flags & 1) == 0)
                    continue;

                printf("wpad: AP station associated\n");

                ap_sessions::session* slot = sessions.acquire(event.address);
                if (slot == nullptr)
                    continue;

                astia::u8 anonce[32];
                astia::u8 gtk[16];

                if (!random_bytes(astia::span<astia::u8>(anonce, sizeof anonce)) ||
                    !random_bytes(astia::span<astia::u8>(gtk, sizeof gtk)))
                    return 1;

                slot->authenticator.begin(
                    pmk, astia::span<const astia::u8>(event.address, 6),
                    astia::span<const astia::u8>(event.bssid, 6), anonce,
                    astia::span<const astia::u8>(gtk, sizeof gtk));

                astia::u8 frame[160];

                const astia::usz length =
                    slot->authenticator.message_1(frame, sizeof frame);

                if (length != 0)
                    (void) send_ap_eapol(link, index, slot->address, frame, length);
            }
            else if (header.type == ASTIA_NL_WIFI_AP_EAPOL &&
                     body_length >= sizeof(astia_wifi_ap_eapol)) {
                astia_wifi_ap_eapol message{};

                memcpy(&message, buffer + sizeof header, sizeof message);

                if (message.length > ASTIA_WIFI_EAPOL_MAX)
                    continue;

                ap_sessions::session* slot = sessions.find(message.address);
                if (slot != nullptr) {
                    astia::u8 frame[160];

                    const astia::usz length = slot->authenticator.receive(
                        astia::span<const astia::u8>(message.frame, message.length),
                        frame, sizeof frame);

                    if (length != 0)
                        (void) send_ap_eapol(link, index, slot->address, frame, length);

                    if (slot->authenticator.step() ==
                        astia::wifi::handshake_ap_step::complete) {
                        printf("wpad: AP handshake complete\n");
                        (void) sessions.release(slot->address);
                    }
                    else if (slot->authenticator.step() ==
                             astia::wifi::handshake_ap_step::failed) {
                        printf("wpad: AP handshake failed\n");
                        (void) sessions.release(slot->address);
                    }
                }
            }
        }
    }

    ap_sessions::session* ap_sessions::acquire(const astia::u8 address[6]) {
        if (session* existing = find(address); existing != nullptr)
            return existing;

        for (session& candidate : _sessions) {
            if (candidate.used)
                continue;

            candidate.used = true;

            for (astia::usz byte = 0; byte < 6; ++byte) {
                candidate.address[byte] = address[byte];
            }

            return &candidate;
        }

        return nullptr;
    }

    ap_sessions::session* ap_sessions::find(const astia::u8 address[6]) {
        for (session& candidate : _sessions) {
            if (candidate.used && same_address(candidate.address, address))
                return &candidate;
        }

        return nullptr;
    }

    bool ap_sessions::release(const astia::u8 address[6]) {
        session* entry = find(address);
        if (entry == nullptr)
            return false;

        entry->used = false;

        return true;
    }

    astia::usz ap_sessions::used() const {
        astia::usz count = 0;

        for (const session& entry : _sessions) {
            count += entry.used ? 1 : 0;
        }

        return count;
    }
} // namespace wpad
