#pragma once

#include <astia/common.hpp>
#include <astia/span.hpp>

namespace astia::wifi {
    inline constexpr usz p256_bytes = 32;

    /// An affine point; `infinity` means the point at infinity.
    struct p256_point {
        u8   x[p256_bytes]{};
        u8   y[p256_bytes]{};
        bool infinity = false;
    };

    /// y may be empty for the point at infinity.
    bool p256_from_bytes(span<const u8> x, span<const u8> y, p256_point& out);

    void p256_to_bytes(const p256_point& in, u8 x[p256_bytes], u8 y[p256_bytes]);

    bool p256_is_on_curve(const p256_point& point);

    /// out = scalar * point.
    bool p256_multiply(const u8 scalar[p256_bytes], const p256_point& point,
                       p256_point& out);

    /// out = left + right.
    bool p256_add(const p256_point& left, const p256_point& right, p256_point& out);
} // namespace astia::wifi
