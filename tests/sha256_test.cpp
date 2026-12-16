#include "sha256.hpp"

#include <stdio.h>

namespace {
    using astia::span;
    using astia::u8;
    using astia::usz;
    using namespace astia::wifi;

    int failures = 0;

    void check(bool condition, const char* text) {
        if (condition)
            return;

        printf("FAIL %s\n", text);
        ++failures;
    }

    u8 hex_digit(char value) {
        return value <= '9' ? static_cast<u8>(value - '0')
                            : static_cast<u8>(value - 'a' + 10);
    }

    bool equals_hex(const u8* data, usz length, const char* text) {
        for (usz index = 0; index < length; ++index) {
            const u8 expected = static_cast<u8>(hex_digit(text[index * 2]) << 4 |
                                                hex_digit(text[index * 2 + 1]));

            if (data[index] != expected)
                return false;
        }

        return true;
    }

    span<const u8> bytes(const char* text, usz length) {
        return span<const u8>(reinterpret_cast<const u8*>(text), length);
    }

    void test_sha256() {
        u8 digest[sha256_bytes];

        sha256(bytes("abc", 3), digest);
        check(equals_hex(
                  digest, sizeof digest,
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
              "sha256 of abc");

        sha256(span<const u8>(), digest);
        check(equals_hex(
                  digest, sizeof digest,
                  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
              "sha256 of empty input");

        const char* long_text =
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

        sha256(bytes(long_text, 56), digest);
        check(equals_hex(
                  digest, sizeof digest,
                  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
              "sha256 of the two-block vector");
    }

    void test_hmac() {
        u8 digest[sha256_bytes];

        hmac_sha256(bytes("Jefe", 4), bytes("what do ya want for nothing?", 28), digest);
        check(equals_hex(
                  digest, sizeof digest,
                  "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
              "hmac-sha256 RFC 4231 case 2");
    }
} // namespace

int main() {
    test_sha256();
    test_hmac();

    if (failures != 0) {
        printf("%d failure(s)\n", failures);

        return 1;
    }

    printf("sha256: all checks passed\n");

    return 0;
}
