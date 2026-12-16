#include "sha256.hpp"

namespace astia::wifi {
    namespace {
        constexpr u32 round_constants[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
            0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
            0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
            0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
            0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };

        u32 rotate_right(u32 value, u32 count) {
            return (value >> count) | (value << (32 - count));
        }

        u32 read_be32(const u8* data) {
            return (static_cast<u32>(data[0]) << 24) | (static_cast<u32>(data[1]) << 16) |
                   (static_cast<u32>(data[2]) << 8) | static_cast<u32>(data[3]);
        }

        void write_be32(u8* data, u32 value) {
            data[0] = static_cast<u8>(value >> 24);
            data[1] = static_cast<u8>(value >> 16);
            data[2] = static_cast<u8>(value >> 8);
            data[3] = static_cast<u8>(value);
        }

        struct sha256_state {
            u32 h[8]{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
            u8  block[64]{};
            usz used   = 0;
            u64 length = 0;
        };

        void sha256_block(sha256_state& state) {
            u32 words[64];

            for (usz index = 0; index < 16; ++index) {
                words[index] = read_be32(state.block + index * 4);
            }

            for (usz index = 16; index < 64; ++index) {
                const u32 s0 = rotate_right(words[index - 15], 7) ^
                               rotate_right(words[index - 15], 18) ^
                               (words[index - 15] >> 3);
                const u32 s1 = rotate_right(words[index - 2], 17) ^
                               rotate_right(words[index - 2], 19) ^
                               (words[index - 2] >> 10);

                words[index] = words[index - 16] + s0 + words[index - 7] + s1;
            }

            u32 a = state.h[0];
            u32 b = state.h[1];
            u32 c = state.h[2];
            u32 d = state.h[3];
            u32 e = state.h[4];
            u32 f = state.h[5];
            u32 g = state.h[6];
            u32 h = state.h[7];

            for (usz index = 0; index < 64; ++index) {
                const u32 s1 =
                    rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
                const u32 choose = (e & f) ^ (~e & g);
                const u32 temp1 = h + s1 + choose + round_constants[index] + words[index];
                const u32 s0 =
                    rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
                const u32 majority = (a & b) ^ (a & c) ^ (b & c);
                const u32 temp2    = s0 + majority;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            state.h[0] += a;
            state.h[1] += b;
            state.h[2] += c;
            state.h[3] += d;
            state.h[4] += e;
            state.h[5] += f;
            state.h[6] += g;
            state.h[7] += h;
        }

        void sha256_update(sha256_state& state, span<const u8> data) {
            state.length += data.size();

            for (usz index = 0; index < data.size(); ++index) {
                state.block[state.used++] = data[index];

                if (state.used == sizeof state.block) {
                    sha256_block(state);

                    state.used = 0;
                }
            }
        }

        void sha256_final(sha256_state& state, u8 out[sha256_bytes]) {
            const u64 bits = state.length * 8;

            state.block[state.used++] = 0x80;

            if (state.used > 56) {
                while (state.used < 64) {
                    state.block[state.used++] = 0;
                }

                sha256_block(state);

                state.used = 0;
            }

            while (state.used < 56) {
                state.block[state.used++] = 0;
            }

            write_be32(state.block + 56, static_cast<u32>(bits >> 32));
            write_be32(state.block + 60, static_cast<u32>(bits));

            sha256_block(state);

            for (usz index = 0; index < 8; ++index) {
                write_be32(out + index * 4, state.h[index]);
            }
        }
    } // namespace

    void sha256(span<const u8> data, u8 out[sha256_bytes]) {
        sha256_state state;

        sha256_update(state, data);
        sha256_final(state, out);
    }

    void hmac_sha256(span<const u8> key, span<const u8> data, u8 out[sha256_bytes]) {
        u8 normalized[64]{};

        if (key.size() > sizeof normalized)
            sha256(key, normalized);
        else
            for (usz index = 0; index < key.size(); ++index) {
                normalized[index] = key[index];
            }

        u8 inner_pad[64];
        u8 outer_pad[64];

        for (usz index = 0; index < sizeof normalized; ++index) {
            inner_pad[index] = normalized[index] ^ 0x36;
            outer_pad[index] = normalized[index] ^ 0x5c;
        }

        sha256_state state;

        sha256_update(state, span<const u8>(inner_pad, sizeof inner_pad));
        sha256_update(state, data);

        u8 inner[sha256_bytes];

        sha256_final(state, inner);

        sha256_state outer;

        sha256_update(outer, span<const u8>(outer_pad, sizeof outer_pad));
        sha256_update(outer, span<const u8>(inner, sizeof inner));

        sha256_final(outer, out);
    }
} // namespace astia::wifi
