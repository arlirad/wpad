#include "config.hpp"

namespace wpad {
    using astia::usz;
    namespace {
        bool is_space(char value) {
            return value == ' ' || value == '\t';
        }

        /// Copy one whitespace-delimited token.  False when it is missing or
        /// does not fit.
        bool take(const char*& cursor, char* out, usz capacity) {
            while (is_space(*cursor)) {
                ++cursor;
            }

            if (*cursor == '\0' || *cursor == '\n')
                return false;

            usz length = 0;

            while (cursor[length] != '\0' && cursor[length] != '\n' &&
                   !is_space(cursor[length])) {
                ++length;
            }

            if (length == 0 || length >= capacity)
                return false;

            for (usz index = 0; index < length; ++index) {
                out[index] = cursor[index];
            }

            out[length] = '\0';
            cursor += length;

            return true;
        }

        void skip_line(const char*& cursor) {
            while (*cursor != '\0' && *cursor != '\n') {
                ++cursor;
            }

            if (*cursor == '\n')
                ++cursor;
        }

        bool text_equal(const char* left, const char* right) {
            while (*left != '\0' && *left == *right) {
                ++left;
                ++right;
            }

            return *left == *right;
        }
    } // namespace

    bool parse_config(const char* text, config& out) {
        out = {};

        if (text == nullptr)
            return false;

        const char* cursor = text;

        while (*cursor != '\0') {
            while (is_space(*cursor) || *cursor == '\n') {
                ++cursor;
            }

            if (*cursor == '\0')
                break;

            if (*cursor == '#') {
                skip_line(cursor);

                continue;
            }

            char verb[16]{};

            if (!take(cursor, verb, sizeof verb) || !text_equal(verb, "network"))
                return false;

            if (out.count == network_max)
                return false;

            known_network& entry = out.networks[out.count];

            if (!take(cursor, entry.ssid, sizeof entry.ssid) ||
                !take(cursor, entry.passphrase, sizeof entry.passphrase))
                return false;

            skip_line(cursor);
            ++out.count;
        }

        return true;
    }

    const known_network* find_network(const config& value, const char* ssid) {
        if (ssid == nullptr)
            return nullptr;

        for (usz index = 0; index < value.count; ++index) {
            if (text_equal(value.networks[index].ssid, ssid))
                return &value.networks[index];
        }

        return nullptr;
    }
} // namespace wpad
