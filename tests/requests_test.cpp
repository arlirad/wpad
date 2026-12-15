#include "requests.hpp"

#include <cstdio>
#include <cstring>

namespace {
    int failures = 0;

    void check(bool condition, const char* text) {
        if (condition)
            return;

        std::printf("FAIL %s\n", text);
        ++failures;
    }
} // namespace

int main() {
    const astia_wifi_interface interface_request = wpad::make_interface(7);

    check(interface_request.index == 7, "interface index is encoded");

    astia_wifi_connect connect{};

    check(wpad::make_connect(3, "astia-secure", "secret123", connect),
          "connect request builds");
    check(connect.index == 3, "connect index is encoded");
    check(connect.ssid_length == 12 && std::memcmp(connect.ssid, "astia-secure", 12) == 0,
          "ssid is copied");
    check(connect.passphrase_length == 9 &&
              std::memcmp(connect.passphrase, "secret123", 9) == 0,
          "passphrase is copied");

    astia_wifi_connect open{};

    check(wpad::make_connect(0, "open", nullptr, open), "open network builds");
    check(open.passphrase_length == 0, "open network has no passphrase");

    check(!wpad::make_connect(0, "0123456789012345678901234567890123456789", nullptr,
                              connect),
          "too long ssid is rejected");
    check(!wpad::make_connect(
              0, "ok",
              "01234567890123456789012345678901234567890123456789012345678901234",
              connect),
          "too long passphrase is rejected");

    if (failures != 0) {
        std::printf("%d failure(s)\n", failures);

        return 1;
    }

    std::printf("requests: all checks passed\n");

    return 0;
}
