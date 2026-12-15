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

    if (failures != 0) {
        printf("%d failure(s)\n", failures);

        return 1;
    }

    printf("control: all checks passed\n");

    return 0;
}
