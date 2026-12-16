#pragma once

#include <astia/common.hpp>
#include <astia/span.hpp>

namespace astia::wifi {
    inline constexpr usz sha256_bytes = 32;

    void sha256(span<const u8> data, u8 out[sha256_bytes]);
    void hmac_sha256(span<const u8> key, span<const u8> data, u8 out[sha256_bytes]);
} // namespace astia::wifi
