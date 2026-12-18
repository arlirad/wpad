#include "ap.hpp"
#include "daemon.hpp"

#include <stdio.h>
#include <string.h>

namespace {
    int failures = 0;

    void check(bool condition, const char* text) {
        if (condition)
            return;

        printf("FAIL %s\n", text);
        ++failures;
    }
} // namespace

int main() {
    using namespace wpad;

    check(parse_control("ping").kind == control_kind::ping, "ping parses");
    check(parse_control("quit").kind == control_kind::quit, "quit parses");

    const control_command connect = parse_control("connect 3 astia-secure secret123");

    check(connect.kind == control_kind::connect, "connect parses");
    check(connect.index == 3, "index parses");
    check(strcmp(connect.ssid, "astia-secure") == 0, "ssid parses");
    check(strcmp(connect.passphrase, "secret123") == 0, "passphrase parses");

    check(parse_control("status").kind == control_kind::status, "status parses");

    const control_command disconnect = parse_control("disconnect 7");

    check(disconnect.kind == control_kind::disconnect, "disconnect parses");
    check(disconnect.index == 7, "disconnect index parses");
    check(parse_control("disconnect").kind == control_kind::invalid,
          "disconnect without index is invalid");

    check(reconnect_delay_ms(0) == 100, "first retry waits 100 ms");
    check(reconnect_delay_ms(3) == 800, "retry backoff doubles");
    check(reconnect_delay_ms(4) == 1600, "retry backoff keeps doubling under the cap");
    check(reconnect_delay_ms(5) == 2000, "retry backoff hits the cap");
    check(reconnect_delay_ms(9) == 2000, "retry backoff is capped");

    check(parse_control("").kind == control_kind::invalid, "empty is invalid");
    check(parse_control(nullptr).kind == control_kind::invalid, "null is invalid");
    check(parse_control("bogus").kind == control_kind::invalid,
          "unknown verb is invalid");
    check(parse_control("connect x ssid pass").kind == control_kind::invalid,
          "bad index is invalid");
    check(parse_control("connect 0 ssid").kind == control_kind::invalid,
          "missing passphrase is invalid");
    check(parse_control("connect 0 0123456789012345678901234567890123 pass").kind ==
              control_kind::invalid,
          "too long ssid is invalid");
    check(parse_control("connect 0 ssid 01234567890123456789012345678901234567"
                        "8901234567890123456789012345678901")
                  .kind == control_kind::invalid,
          "too long passphrase is invalid");

    connection_state connection;

    char text[64];

    (void) connection.describe(text, sizeof text);
    check(strcmp(text, "disconnected\n") == 0, "a fresh state is disconnected");

    connection.note_connected(3, "astia-secure");
    (void) connection.describe(text, sizeof text);
    check(strcmp(text, "connected 3 astia-secure\n") == 0, "a connection is described");

    check(connection.describe(text, 8) == 7, "describe truncates to the capacity");

    connection.note_disconnected();
    (void) connection.describe(text, sizeof text);
    check(strcmp(text, "disconnected\n") == 0, "disconnect clears the state");

    ap_sessions sessions;
    astia::u8   addresses[ap_sessions::capacity + 1][6]{};

    for (astia::usz index = 0; index < ap_sessions::capacity + 1; ++index) {
        addresses[index][5] = static_cast<astia::u8>(index + 1);
    }

    for (astia::usz index = 0; index < ap_sessions::capacity; ++index) {
        check(sessions.acquire(addresses[index]) != nullptr, "a session is acquired");
    }

    check(sessions.acquire(addresses[ap_sessions::capacity]) == nullptr,
          "a fifth station is rejected");
    check(sessions.acquire(addresses[0]) == sessions.find(addresses[0]),
          "acquiring an existing station returns its session");
    check(sessions.used() == ap_sessions::capacity, "all sessions are used");
    check(sessions.release(addresses[0]), "a session is released");
    check(sessions.acquire(addresses[ap_sessions::capacity]) != nullptr,
          "the freed session is reused");

    if (failures != 0) {
        printf("%d failure(s)\n", failures);

        return 1;
    }

    printf("control: all checks passed\n");

    return 0;
}
