#include "config.hpp"
#include "selection.hpp"

#include <stdio.h>
#include <string.h>

namespace {
    using astia::u32;
    using astia::usz;

    int failures = 0;

    void check(bool condition, const char* text) {
        if (condition)
            return;

        printf("FAIL %s\n", text);
        ++failures;
    }

    astia_wifi_bss bss(const char* ssid, int signal, astia::u8 cipher = 1) {
        astia_wifi_bss row{};

        const usz length = strlen(ssid);

        row.ssid_length = static_cast<astia::u8>(length);
        row.signal      = static_cast<astia::i16>(signal);
        row.cipher      = cipher;

        for (usz index = 0; index < length; ++index) {
            row.ssid[index] = static_cast<astia::u8>(ssid[index]);
        }

        return row;
    }
} // namespace

int main() {
    wpad::config parsed;

    check(wpad::parse_config("# home\n"
                             "network astia-secure secret123\n"
                             "\n"
                             "network office hunter2hunter2\n",
                             parsed),
          "config parses");
    check(parsed.count == 2, "two networks");
    check(wpad::find_network(parsed, "astia-secure") != nullptr, "known ssid");
    check(wpad::find_network(parsed, "missing") == nullptr, "unknown ssid");
    check(strcmp(wpad::find_network(parsed, "office")->passphrase, "hunter2hunter2") == 0,
          "passphrase is stored");

    check(!wpad::parse_config("bogus line\n", parsed), "unknown verb fails");
    check(!wpad::parse_config("network only-ssid\n", parsed), "missing passphrase fails");
    check(
        !wpad::parse_config("network 0123456789012345678901234567890123 pass\n", parsed),
        "too long ssid fails");
    check(!wpad::parse_config("network a pp\nnetwork b pp\nnetwork c pp\nnetwork d pp\n"
                              "network e pp\nnetwork f pp\nnetwork g pp\nnetwork h pp\n"
                              "network i pp\n",
                              parsed),
          "too many networks fails");

    check(wpad::parse_config("network astia-secure secret123\n"
                             "network office hunter2hunter2\n",
                             parsed),
          "config reparses for selection");

    const astia_wifi_bss rows[] = {
        bss("neighbour", -20),
        bss("astia-secure", -70),
        bss("office", -40),
        bss("astia-secure", -50),
    };

    wpad::selected_network selected;

    check(wpad::select_network(parsed, astia::span<const astia_wifi_bss>(rows, 4), 2,
                               selected),
          "a known network is selected");
    check(selected.index == 2, "radio index is kept");
    check(selected.signal == -40, "the strongest known BSS wins");
    check(selected.ssid_length == 6 && memcmp(selected.ssid, "office", 6) == 0,
          "selected ssid");

    const astia_wifi_bss mixed[] = {
        bss("astia-secure", -20, 0),
        bss("astia-secure", -60, 1),
    };

    check(wpad::select_network(parsed, astia::span<const astia_wifi_bss>(mixed, 2), 0,
                               selected),
          "a keyed network is selected from mixed rows");
    check(selected.signal == -60, "an open BSS is not used for a keyed network");

    char formatted[64];

    check(wpad::format_bss(bss("office", -40), formatted, sizeof formatted) > 0,
          "a BSS formats");
    check(strcmp(formatted, "office|-40|0|1") == 0, "formatted BSS matches");

    const astia_wifi_bss unknown[] = {bss("other", -30)};

    check(!wpad::select_network(parsed, astia::span<const astia_wifi_bss>(unknown, 1), 0,
                                selected),
          "nothing is selected without a known network");

    if (failures != 0) {
        printf("%d failure(s)\n", failures);

        return 1;
    }

    printf("config: all checks passed\n");

    return 0;
}
