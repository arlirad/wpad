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

    /// out = -point, the reflection across the x-axis.
    bool p256_negate(const p256_point& point, p256_point& out);

    /// Solve y^2 = x^3 - 3x + b for `x`.  `has_point` is false when `x` is not
    /// the abscissa of any curve point; `y` receives one of the two roots.
    /// Returns false only when `x` is not a field element (x >= p).
    bool p256_y_from_x(const u8 x[p256_bytes], u8 y[p256_bytes], bool& has_point);

    /// True when 1 < scalar < q: the range Dragonfly requires for private
    /// scalars, masks and peer scalars.
    bool p256_scalar_valid(const u8 scalar[p256_bytes]);

    /// out = (left + right) mod q.
    void p256_scalar_add(const u8 left[p256_bytes], const u8 right[p256_bytes],
                         u8 out[p256_bytes]);

    /// Reduce a big-endian integer modulo p-1 and add one: the Dragonfly
    /// hunting-and-pecking seed.
    void p256_reduce_seed(span<const u8> value, u8 seed[p256_bytes]);
} // namespace astia::wifi
