#pragma once

#include <astia/common.hpp>
#include <astia/span.hpp>

#include "p256.hpp"

namespace astia::wifi {
    // Dragonfly (RFC 7664) over P-256 with SHA-256.  This is functional
    // groundwork: the P-256 scalar multiplication and the residue test in
    // hunting-and-pecking are not constant time yet, so it is not hardened
    // against local side channels.

    inline constexpr usz sae_scalar_bytes = p256_bytes;
    inline constexpr usz sae_hash_bytes   = 32;
    inline constexpr usz sae_key_bytes    = 32;

    /// Identities and passwords longer than these are rejected rather than
    /// truncated.  MAC addresses and normal passphrases fit easily.
    inline constexpr usz sae_max_identity_bytes = 64;
    inline constexpr usz sae_max_password_bytes = 128;

    /// RFC 7664 recommends running at least k hunting-and-pecking rounds to
    /// blunt side channels; 802.11 uses 40.
    inline constexpr usz sae_hunting_pecking_min = 40;

    /// One peer's half of the commit exchange.
    struct sae_commit {
        u8         scalar[sae_scalar_bytes]{};
        p256_point element;
    };

    /// The shared secret stretched into a key confirmation key and a master
    /// key.
    struct sae_keys {
        u8 kck[sae_key_bytes]{};
        u8 mk[sae_key_bytes]{};
    };

    /// Derive the Password Element (RFC 7664 section 3.2.1) from a shared
    /// password and the two peer identities.
    bool sae_derive_pe(span<const u8> password, span<const u8> id_a, span<const u8> id_b,
                       p256_point& pe);

    /// One side of a Dragonfly exchange (RFC 7664 sections 3.3 and 3.4).
    class sae_exchange {
        public:
        /// Start from the shared PE and caller-supplied randomness.  Both
        /// scalars must be in (1, q).  False means the values must be thrown
        /// away and regenerated (for instance when the combined scalar would
        /// be below two).
        bool begin(const p256_point& pe, const u8 private_key[sae_scalar_bytes],
                   const u8 mask[sae_scalar_bytes]);

        const sae_commit& commit() const {
            return _commit;
        }

        /// Validate the peer commit and derive the key confirmation and
        /// master keys.  Rejects reflections, out-of-range scalars and
        /// invalid elements.
        bool finish(const sae_commit& peer);

        /// H(kck | our scalar | peer scalar | our element | peer element |
        /// sender_id), the confirmation this side sends.
        bool confirm(span<const u8> sender_id, u8 out[sae_hash_bytes]) const;

        /// Verify a confirmation the peer sent; `sender_id` is the peer's.
        bool verify_confirm(span<const u8> sender_id,
                            const u8       confirmation[sae_hash_bytes]) const;

        const sae_keys& keys() const {
            return _keys;
        }

        private:
        p256_point _pe;
        u8         _private[sae_scalar_bytes]{};
        sae_commit _commit;
        sae_commit _peer;
        bool       _started  = false;
        bool       _has_peer = false;
        sae_keys   _keys;
    };
} // namespace astia::wifi
