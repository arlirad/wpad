#include "p256.hpp"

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

    void parse_hex(const char* text, u8* out, usz length) {
        for (usz index = 0; index < length; ++index) {
            out[index] = static_cast<u8>(hex_digit(text[index * 2]) << 4 |
                                         hex_digit(text[index * 2 + 1]));
        }
    }

    bool equals(const u8* left, const u8* right, usz length) {
        for (usz index = 0; index < length; ++index) {
            if (left[index] != right[index])
                return false;
        }

        return true;
    }

    const char* generator_x =
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    const char* generator_y =
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    const char* double_x =
        "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978";
    const char* double_y =
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";
    const char* order_hex =
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    const char* prime_hex =
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
} // namespace

int main() {
    u8 gx[p256_bytes];
    u8 gy[p256_bytes];
    u8 dx[p256_bytes];
    u8 dy[p256_bytes];

    parse_hex(generator_x, gx, sizeof gx);
    parse_hex(generator_y, gy, sizeof gy);
    parse_hex(double_x, dx, sizeof dx);
    parse_hex(double_y, dy, sizeof dy);

    p256_point generator;
    p256_point doubled;

    check(p256_from_bytes(span<const u8>(gx, sizeof gx), span<const u8>(gy, sizeof gy),
                          generator),
          "generator parses");
    check(p256_from_bytes(span<const u8>(dx, sizeof dx), span<const u8>(dy, sizeof dy),
                          doubled),
          "2G parses");
    check(p256_is_on_curve(generator), "generator is on the curve");

    p256_point sum;

    check(p256_add(generator, generator, sum), "G + G computes");
    check(equals(sum.x, dx, p256_bytes) && equals(sum.y, dy, p256_bytes), "G + G is 2G");

    u8 scalar_two[p256_bytes]{};

    scalar_two[p256_bytes - 1] = 2;

    p256_point product;

    check(p256_multiply(scalar_two, generator, product), "2 * G computes");
    check(equals(product.x, dx, p256_bytes) && equals(product.y, dy, p256_bytes),
          "2 * G is 2G");

    u8 scalar_one[p256_bytes]{};

    scalar_one[p256_bytes - 1] = 1;

    check(p256_multiply(scalar_one, generator, product), "1 * G computes");
    check(equals(product.x, gx, p256_bytes) && equals(product.y, gy, p256_bytes),
          "1 * G is G");

    u8 scalar_three[p256_bytes]{};

    scalar_three[p256_bytes - 1] = 3;

    p256_point tripled;
    p256_point expected;

    check(p256_multiply(scalar_three, generator, tripled), "3 * G computes");
    check(p256_add(doubled, generator, expected), "2G + G computes");
    check(equals(tripled.x, expected.x, p256_bytes) &&
              equals(tripled.y, expected.y, p256_bytes),
          "3 * G equals 2G + G");

    u8 scalar_zero[p256_bytes]{};

    check(p256_multiply(scalar_zero, generator, product), "0 * G computes");
    check(product.infinity, "0 * G is the point at infinity");

    u8 bad_y[p256_bytes];

    for (usz index = 0; index < p256_bytes; ++index) {
        bad_y[index] = gy[index];
    }

    bad_y[p256_bytes - 1] ^= 1;

    check(!p256_from_bytes(span<const u8>(gx, sizeof gx),
                           span<const u8>(bad_y, sizeof bad_y), doubled),
          "a point off the curve is rejected");

    p256_point negated;

    check(p256_negate(generator, negated), "G negates");

    p256_point cancelled;

    check(p256_add(generator, negated, cancelled), "G + -G computes");
    check(cancelled.infinity, "G + -G is the point at infinity");

    u8   root[p256_bytes];
    bool has_point = false;

    check(p256_y_from_x(gx, root, has_point), "G.x solves");
    check(has_point, "G.x has a point");

    p256_point solved;

    check(p256_from_bytes(span<const u8>(gx, p256_bytes),
                          span<const u8>(root, p256_bytes), solved),
          "solved root is on the curve");

    u8 negated_x[p256_bytes];
    u8 negated_y[p256_bytes];

    p256_to_bytes(negated, negated_x, negated_y);
    check(equals(root, gy, p256_bytes) || equals(root, negated_y, p256_bytes),
          "solved root is G.y or -G.y");

    bool found_missing = false;

    for (u8 small = 0; small < 16 && !found_missing; ++small) {
        u8 candidate[p256_bytes]{};

        candidate[p256_bytes - 1] = small;

        u8   other_root[p256_bytes];
        bool other_has = true;

        check(p256_y_from_x(candidate, other_root, other_has), "small x parses");

        if (!other_has)
            found_missing = true;
    }

    check(found_missing, "some x has no curve point");

    u8 two[p256_bytes]{};
    u8 five[p256_bytes]{};
    u8 seven[p256_bytes]{};

    two[p256_bytes - 1]   = 2;
    five[p256_bytes - 1]  = 5;
    seven[p256_bytes - 1] = 7;

    check(!p256_scalar_valid(scalar_zero), "0 is not a valid scalar");
    check(!p256_scalar_valid(scalar_one), "1 is not a valid scalar");
    check(p256_scalar_valid(two), "2 is a valid scalar");

    u8 order[p256_bytes];
    u8 prime[p256_bytes];

    parse_hex(order_hex, order, p256_bytes);
    parse_hex(prime_hex, prime, p256_bytes);

    check(!p256_scalar_valid(order), "q is not a valid scalar");

    u8 order_minus_one[p256_bytes];
    u8 order_minus_two[p256_bytes];

    for (usz index = 0; index < p256_bytes; ++index) {
        order_minus_one[index] = order[index];
        order_minus_two[index] = order[index];
    }

    order_minus_one[p256_bytes - 1] -= 1;
    order_minus_two[p256_bytes - 1] -= 2;

    check(p256_scalar_valid(order_minus_one), "q-1 is a valid scalar");

    u8 all_ones[p256_bytes];

    for (usz index = 0; index < p256_bytes; ++index) {
        all_ones[index] = 0xff;
    }

    check(!p256_scalar_valid(all_ones), "2^256-1 is not a valid scalar");

    u8 result[p256_bytes];

    p256_scalar_add(five, seven, result);
    check(result[p256_bytes - 1] == 12, "5 + 7 = 12");

    p256_scalar_add(order_minus_one, two, result);
    check(equals(result, scalar_one, p256_bytes), "q-1 + 2 = 1 mod q");

    p256_scalar_add(order_minus_one, order_minus_one, result);
    check(equals(result, order_minus_two, p256_bytes), "q-1 + q-1 = q-2");

    p256_scalar_add(order_minus_one, scalar_one, result);
    check(result[p256_bytes - 1] == 0, "q-1 + 1 = 0 mod q");

    u8 seed[p256_bytes];
    u8 wide[40]{};

    p256_reduce_seed(span<const u8>(wide, sizeof wide), seed);
    check(seed[p256_bytes - 1] == 1, "zero reduces to seed 1");

    u8 prime_minus_one[p256_bytes];
    u8 prime_minus_two[p256_bytes];

    for (usz index = 0; index < p256_bytes; ++index) {
        prime_minus_one[index] = prime[index];
        prime_minus_two[index] = prime[index];
    }

    prime_minus_one[p256_bytes - 1] -= 1;
    prime_minus_two[p256_bytes - 1] -= 2;

    p256_reduce_seed(span<const u8>(prime_minus_one, p256_bytes), seed);
    check(seed[p256_bytes - 1] == 1, "p-1 reduces to seed 1");

    p256_reduce_seed(span<const u8>(prime_minus_two, p256_bytes), seed);
    check(equals(seed, prime_minus_one, p256_bytes), "p-2 reduces to seed p-1");

    for (usz index = 0; index < sizeof wide; ++index) {
        wide[index] = static_cast<u8>(index);
    }

    u8 expected_seed[p256_bytes];

    parse_hex("0c0e1012080706051011121314141414141312111c1d1e1f202326292c31363c",
              expected_seed, p256_bytes);

    p256_reduce_seed(span<const u8>(wide, sizeof wide), seed);
    check(equals(seed, expected_seed, p256_bytes),
          "a wide value reduces as the reference does");

    if (failures != 0) {
        printf("%d failure(s)\n", failures);

        return 1;
    }

    printf("p256: all checks passed\n");

    return 0;
}
