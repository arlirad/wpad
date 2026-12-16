#include "sae.hpp"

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

    const u8 password[]       = {'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};
    const u8 wrong_password[] = {'p', 'a', 's', 's', 'w', 'o', 'r', 'e'};
    const u8 id_a[6]          = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const u8 id_b[6]          = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};

    // Pinned with an independent Python implementation of RFC 7664.
    const char* pe_x_hex =
        "989620cbb93f701161344b3c87b2cef799c6485ea99dd4e21de3c069c2ea565a";
    const char* pe_y_hex =
        "2c6367864f4afbc1f3f8a123870f0e652e342b062b513a07e7c25a36cedbf0be";

    const char* alice_private_hex =
        "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const char* alice_mask_hex =
        "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00";
    const char* bob_private_hex =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const char* bob_mask_hex =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const char* order_hex =
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
} // namespace

int main() {
    u8 alice_private[sae_scalar_bytes];
    u8 alice_mask[sae_scalar_bytes];
    u8 bob_private[sae_scalar_bytes];
    u8 bob_mask[sae_scalar_bytes];
    u8 order[sae_scalar_bytes];

    parse_hex(alice_private_hex, alice_private, sizeof alice_private);
    parse_hex(alice_mask_hex, alice_mask, sizeof alice_mask);
    parse_hex(bob_private_hex, bob_private, sizeof bob_private);
    parse_hex(bob_mask_hex, bob_mask, sizeof bob_mask);
    parse_hex(order_hex, order, sizeof order);

    p256_point pe;

    check(sae_derive_pe(span<const u8>(password, sizeof password),
                        span<const u8>(id_a, sizeof id_a),
                        span<const u8>(id_b, sizeof id_b), pe),
          "PE derives");
    check(!pe.infinity && p256_is_on_curve(pe), "PE is a curve point");

    u8 expected_x[p256_bytes];
    u8 expected_y[p256_bytes];

    parse_hex(pe_x_hex, expected_x, sizeof expected_x);
    parse_hex(pe_y_hex, expected_y, sizeof expected_y);

    check(equals(pe.x, expected_x, p256_bytes) && equals(pe.y, expected_y, p256_bytes),
          "PE matches the reference value");

    p256_point swapped;

    check(sae_derive_pe(span<const u8>(password, sizeof password),
                        span<const u8>(id_b, sizeof id_b),
                        span<const u8>(id_a, sizeof id_a), swapped),
          "PE derives with swapped identities");
    check(equals(swapped.x, pe.x, p256_bytes) && equals(swapped.y, pe.y, p256_bytes),
          "PE does not depend on identity order");

    p256_point other_pe;

    check(sae_derive_pe(span<const u8>(wrong_password, sizeof wrong_password),
                        span<const u8>(id_a, sizeof id_a),
                        span<const u8>(id_b, sizeof id_b), other_pe),
          "PE derives from another password");
    check(!equals(other_pe.x, pe.x, p256_bytes),
          "different passwords give different PEs");

    sae_exchange alice;
    sae_exchange bob;

    check(alice.begin(pe, alice_private, alice_mask), "alice begins");
    check(bob.begin(pe, bob_private, bob_mask), "bob begins");

    check(!alice.finish(alice.commit()), "reflection is rejected");

    check(alice.finish(bob.commit()), "alice finishes");
    check(bob.finish(alice.commit()), "bob finishes");
    check(equals(alice.keys().kck, bob.keys().kck, sae_key_bytes), "kck agrees");
    check(equals(alice.keys().mk, bob.keys().mk, sae_key_bytes), "mk agrees");

    u8 alice_confirm[sae_hash_bytes];
    u8 bob_confirm[sae_hash_bytes];

    check(alice.confirm(span<const u8>(id_a, sizeof id_a), alice_confirm),
          "alice confirms");
    check(bob.confirm(span<const u8>(id_b, sizeof id_b), bob_confirm), "bob confirms");
    check(bob.verify_confirm(span<const u8>(id_a, sizeof id_a), alice_confirm),
          "alice's confirmation verifies at bob");
    check(alice.verify_confirm(span<const u8>(id_b, sizeof id_b), bob_confirm),
          "bob's confirmation verifies at alice");
    check(!bob.verify_confirm(span<const u8>(id_b, sizeof id_b), alice_confirm),
          "confirmation with the wrong sender id fails");

    alice_confirm[0] ^= 1;

    check(!bob.verify_confirm(span<const u8>(id_a, sizeof id_a), alice_confirm),
          "tampered confirmation fails");

    sae_exchange dave;

    check(dave.begin(pe, alice_private, alice_mask), "dave begins");

    sae_commit tampered = bob.commit();

    for (usz index = 0; index < sae_scalar_bytes; ++index) {
        tampered.scalar[index] = order[index];
    }

    check(!dave.finish(tampered), "peer scalar equal to q is rejected");

    tampered                  = bob.commit();
    tampered.element.infinity = true;

    check(!dave.finish(tampered), "infinite peer element is rejected");

    tampered = bob.commit();
    tampered.element.x[0] ^= 1;

    check(!dave.finish(tampered), "off-curve peer element is rejected");

    sae_exchange unaided;

    u8 unaided_confirm[sae_hash_bytes];

    check(!unaided.finish(bob.commit()), "finish before begin fails");
    check(!unaided.confirm(span<const u8>(id_a, sizeof id_a), unaided_confirm),
          "confirm before begin fails");

    u8 zero[sae_scalar_bytes]{};
    u8 one[sae_scalar_bytes]{};

    one[sae_scalar_bytes - 1] = 1;

    check(!alice.begin(pe, zero, alice_mask), "zero private scalar is rejected");
    check(!alice.begin(pe, one, alice_mask), "private scalar one is rejected");
    check(!alice.begin(pe, order, alice_mask), "private scalar q is rejected");
    check(!alice.begin(pe, alice_private, zero), "zero mask is rejected");

    p256_point infinite;

    infinite.infinity = true;

    check(!alice.begin(infinite, alice_private, alice_mask), "infinite PE is rejected");

    sae_exchange alice2;
    sae_exchange bob2;

    check(alice2.begin(pe, alice_private, alice_mask), "alice2 begins");
    check(bob2.begin(other_pe, bob_private, bob_mask), "bob2 begins");

    const bool alice2_done = alice2.finish(bob2.commit());
    const bool bob2_done   = bob2.finish(alice2.commit());

    check(alice2_done && bob2_done, "both sides finish with different PEs");
    check(!equals(alice2.keys().kck, bob2.keys().kck, sae_key_bytes),
          "different PEs give different kcks");

    u8 wrong_confirm[sae_hash_bytes];

    check(alice2.confirm(span<const u8>(id_a, sizeof id_a), wrong_confirm),
          "alice2 confirms");
    check(!bob2.verify_confirm(span<const u8>(id_a, sizeof id_a), wrong_confirm),
          "confirmation fails with mismatched passwords");

    if (failures != 0) {
        printf("%d failure(s)\n", failures);

        return 1;
    }

    printf("sae: all checks passed\n");

    return 0;
}
