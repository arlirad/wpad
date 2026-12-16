#include "sae.hpp"

#include "sha256.hpp"

namespace astia::wifi {
    namespace {
        constexpr usz kdf_counter_bytes = 4;

        const char hunting_label[]    = "Dragonfly Hunting and Pecking";
        const char derivation_label[] = "Dragonfly Key Derivation";

        span<const u8> text_bytes(const char* text, usz length) {
            return span<const u8>(reinterpret_cast<const u8*>(text), length);
        }

        /// Lexicographic comparison; a prefix sorts before a longer value.
        bool is_less(span<const u8> left, span<const u8> right) {
            const usz common = left.size() < right.size() ? left.size() : right.size();

            for (usz index = 0; index < common; ++index) {
                if (left[index] != right[index])
                    return left[index] < right[index];
            }

            return left.size() < right.size();
        }

        /// FIPS 186-4 B.5.1 counter-mode KDF over SHA-256:
        /// H(counter || label || key), truncated to out_length bytes.
        bool kdf(span<const u8> key, span<const u8> label, u8* out, usz out_length) {
            u8 input[kdf_counter_bytes + 64 + 64];

            if (label.size() + key.size() + kdf_counter_bytes > sizeof input)
                return false;

            usz written = 0;

            for (u32 counter = 1; written < out_length; ++counter) {
                input[0] = static_cast<u8>(counter >> 24);
                input[1] = static_cast<u8>(counter >> 16);
                input[2] = static_cast<u8>(counter >> 8);
                input[3] = static_cast<u8>(counter);

                usz length = kdf_counter_bytes;

                for (usz index = 0; index < label.size(); ++index) {
                    input[length++] = label[index];
                }

                for (usz index = 0; index < key.size(); ++index) {
                    input[length++] = key[index];
                }

                u8 block[sha256_bytes];

                sha256(span<const u8>(input, length), block);

                const usz remaining = out_length - written;
                const usz take      = remaining < sha256_bytes ? remaining : sha256_bytes;

                for (usz index = 0; index < take; ++index) {
                    out[written + index] = block[index];
                }

                written += take;
            }

            return true;
        }

        /// RFC 7664 section 2.1: coordinates in (0, p) on the curve, and not
        /// the point at infinity.
        bool element_valid(const p256_point& element) {
            if (element.infinity || !p256_is_on_curve(element))
                return false;

            bool x_nonzero = false;
            bool y_nonzero = false;

            for (usz index = 0; index < p256_bytes; ++index) {
                x_nonzero = x_nonzero || element.x[index] != 0;
                y_nonzero = y_nonzero || element.y[index] != 0;
            }

            return x_nonzero && y_nonzero;
        }

        bool commit_equal(const sae_commit& left, const sae_commit& right) {
            for (usz index = 0; index < sae_scalar_bytes; ++index) {
                if (left.scalar[index] != right.scalar[index])
                    return false;
            }

            if (left.element.infinity != right.element.infinity)
                return false;

            for (usz index = 0; index < p256_bytes; ++index) {
                if (left.element.x[index] != right.element.x[index] ||
                    left.element.y[index] != right.element.y[index])
                    return false;
            }

            return true;
        }

        /// H(kck | sender scalar | receiver scalar | sender element |
        /// receiver element | sender id).
        bool confirm_hash(const u8 kck[sae_key_bytes], const sae_commit& sender,
                          const sae_commit& receiver, span<const u8> sender_id,
                          u8 out[sae_hash_bytes]) {
            constexpr usz capacity = sae_key_bytes + 2 * sae_scalar_bytes +
                                     4 * p256_bytes + sae_max_identity_bytes;

            if (sender_id.size() > sae_max_identity_bytes)
                return false;

            u8  input[capacity];
            usz length = 0;

            for (usz index = 0; index < sae_key_bytes; ++index) {
                input[length++] = kck[index];
            }

            for (usz index = 0; index < sae_scalar_bytes; ++index) {
                input[length++] = sender.scalar[index];
            }

            for (usz index = 0; index < sae_scalar_bytes; ++index) {
                input[length++] = receiver.scalar[index];
            }

            for (usz index = 0; index < p256_bytes; ++index) {
                input[length++] = sender.element.x[index];
            }

            for (usz index = 0; index < p256_bytes; ++index) {
                input[length++] = sender.element.y[index];
            }

            for (usz index = 0; index < p256_bytes; ++index) {
                input[length++] = receiver.element.x[index];
            }

            for (usz index = 0; index < p256_bytes; ++index) {
                input[length++] = receiver.element.y[index];
            }

            for (usz index = 0; index < sender_id.size(); ++index) {
                input[length++] = sender_id[index];
            }

            sha256(span<const u8>(input, length), out);

            return true;
        }
    } // namespace

    bool sae_derive_pe(span<const u8> password, span<const u8> id_a, span<const u8> id_b,
                       p256_point& pe) {
        if (password.size() > sae_max_password_bytes ||
            id_a.size() > sae_max_identity_bytes || id_b.size() > sae_max_identity_bytes)
            return false;

        span<const u8> first  = id_a;
        span<const u8> second = id_b;

        if (is_less(first, second)) {
            first  = id_b;
            second = id_a;
        }

        constexpr usz input_capacity =
            2 * sae_max_identity_bytes + sae_max_password_bytes + 1;

        u8  input[input_capacity];
        usz length = 0;

        for (usz index = 0; index < first.size(); ++index) {
            input[length++] = first[index];
        }

        for (usz index = 0; index < second.size(); ++index) {
            input[length++] = second[index];
        }

        for (usz index = 0; index < password.size(); ++index) {
            input[length++] = password[index];
        }

        bool found = false;
        u8   x[p256_bytes]{};
        u8   y[p256_bytes]{};
        u8   saved_base[sha256_bytes]{};

        for (u32 counter = 1; counter <= 255; ++counter) {
            input[length] = static_cast<u8>(counter);

            u8 base[sha256_bytes];

            sha256(span<const u8>(input, length + 1), base);

            u8 temp[40];

            if (!kdf(span<const u8>(base, sizeof base),
                     text_bytes(hunting_label, sizeof hunting_label - 1), temp,
                     sizeof temp))
                return false;

            u8 seed[p256_bytes];

            p256_reduce_seed(span<const u8>(temp, sizeof temp), seed);

            bool has_point = false;
            u8   candidate_y[p256_bytes];

            if (!p256_y_from_x(seed, candidate_y, has_point))
                return false;

            if (has_point && !found) {
                found = true;

                for (usz index = 0; index < p256_bytes; ++index) {
                    x[index]          = seed[index];
                    y[index]          = candidate_y[index];
                    saved_base[index] = base[index];
                }
            }

            if (found && counter >= sae_hunting_pecking_min)
                break;
        }

        if (!found)
            return false;

        p256_point point;

        if (!p256_from_bytes(span<const u8>(x, p256_bytes), span<const u8>(y, p256_bytes),
                             point))
            return false;

        // The stored base's low bit picks which of the two roots is PE.
        if (((y[p256_bytes - 1] ^ saved_base[sha256_bytes - 1]) & 1) != 0) {
            if (!p256_negate(point, point))
                return false;
        }

        pe = point;

        return true;
    }

    bool sae_exchange::begin(const p256_point& pe, const u8 private_key[sae_scalar_bytes],
                             const u8 mask[sae_scalar_bytes]) {
        if (!element_valid(pe))
            return false;

        if (!p256_scalar_valid(private_key) || !p256_scalar_valid(mask))
            return false;

        u8 scalar[sae_scalar_bytes];

        p256_scalar_add(private_key, mask, scalar);

        if (!p256_scalar_valid(scalar))
            return false;

        p256_point element;

        if (!p256_multiply(mask, pe, element))
            return false;

        if (!p256_negate(element, element))
            return false;

        _pe = pe;

        for (usz index = 0; index < sae_scalar_bytes; ++index) {
            _private[index]       = private_key[index];
            _commit.scalar[index] = scalar[index];
        }

        _commit.element = element;
        _peer           = {};
        _keys           = {};
        _started        = true;
        _has_peer       = false;

        return true;
    }

    bool sae_exchange::finish(const sae_commit& peer) {
        if (!_started)
            return false;

        // Identical values are a reflection attack.
        if (commit_equal(peer, _commit))
            return false;

        if (!p256_scalar_valid(peer.scalar))
            return false;

        if (!element_valid(peer.element))
            return false;

        p256_point masked;

        if (!p256_multiply(peer.scalar, _pe, masked))
            return false;

        p256_point combined;

        if (!p256_add(peer.element, masked, combined))
            return false;

        p256_point secret;

        if (!p256_multiply(_private, combined, secret))
            return false;

        if (secret.infinity)
            return false;

        u8 material[2 * sae_key_bytes];

        if (!kdf(span<const u8>(secret.x, p256_bytes),
                 text_bytes(derivation_label, sizeof derivation_label - 1), material,
                 sizeof material))
            return false;

        for (usz index = 0; index < sae_key_bytes; ++index) {
            _keys.kck[index] = material[index];
            _keys.mk[index]  = material[sae_key_bytes + index];
        }

        _peer     = peer;
        _has_peer = true;

        return true;
    }

    bool sae_exchange::confirm(span<const u8> sender_id, u8 out[sae_hash_bytes]) const {
        if (!_has_peer)
            return false;

        return confirm_hash(_keys.kck, _commit, _peer, sender_id, out);
    }

    bool sae_exchange::verify_confirm(span<const u8> sender_id,
                                      const u8       confirmation[sae_hash_bytes]) const {
        if (!_has_peer)
            return false;

        u8 computed[sae_hash_bytes];

        if (!confirm_hash(_keys.kck, _peer, _commit, sender_id, computed))
            return false;

        u8 difference = 0;

        for (usz index = 0; index < sae_hash_bytes; ++index) {
            difference =
                static_cast<u8>(difference | (computed[index] ^ confirmation[index]));
        }

        return difference == 0;
    }
} // namespace astia::wifi
