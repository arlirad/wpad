#include "p256.hpp"

namespace astia::wifi {
    namespace {
        /*
         * P-256 field arithmetic in Montgomery form.
         *
         * p = 2^256 - 2^224 + 2^192 + 2^96 - 1, R = 2^256, n0 = -p^-1 mod
         * 2^32 = 1.  Values are 8 little-endian 32-bit limbs.
         */
        constexpr usz limbs = 8;

        struct field {
            u32 v[limbs]{};
        };

        constexpr u32 modulus[limbs] = {0xffffffffu, 0xffffffffu, 0xffffffffu, 0u, 0u,
                                        0u,          1u,          0xffffffffu};

        constexpr u32 curve_b[limbs] = {0x27d2604bu, 0x3bce3c3eu, 0xcc53b0f6u,
                                        0x651d06b0u, 0x769886bcu, 0xb3ebbd55u,
                                        0xaa3a93e7u, 0x5ac635d8u};

        field modulus_field() {
            field value{};

            for (usz index = 0; index < limbs; ++index) {
                value.v[index] = modulus[index];
            }

            return value;
        }

        bool is_zero(const field& value) {
            for (usz index = 0; index < limbs; ++index) {
                if (value.v[index] != 0)
                    return false;
            }

            return true;
        }

        bool greater_equal(const field& left, const field& right) {
            for (usz index = limbs; index-- > 0;) {
                if (left.v[index] != right.v[index])
                    return left.v[index] > right.v[index];
            }

            return true;
        }

        void subtract_raw(field& out, const field& left, const field& right) {
            u64 borrow = 0;

            for (usz index = 0; index < limbs; ++index) {
                const u64 difference =
                    static_cast<u64>(left.v[index]) - right.v[index] - borrow;

                out.v[index] = static_cast<u32>(difference);
                borrow       = (difference >> 32) & 1;
            }
        }

        field add(const field& left, const field& right) {
            field out{};

            u64 carry = 0;

            for (usz index = 0; index < limbs; ++index) {
                const u64 sum = static_cast<u64>(left.v[index]) + right.v[index] + carry;

                out.v[index] = static_cast<u32>(sum);
                carry        = sum >> 32;
            }

            if (carry != 0 || greater_equal(out, modulus_field())) {
                field reduced{};

                subtract_raw(reduced, out, modulus_field());

                return reduced;
            }

            return out;
        }

        field subtract(const field& left, const field& right) {
            if (greater_equal(left, right)) {
                field out{};

                subtract_raw(out, left, right);

                return out;
            }

            field sum{};

            u64 carry = 0;

            for (usz index = 0; index < limbs; ++index) {
                const u64 total =
                    static_cast<u64>(left.v[index]) + modulus[index] + carry;

                sum.v[index] = static_cast<u32>(total);
                carry        = total >> 32;
            }

            field out{};

            u64 borrow = 0;

            for (usz index = 0; index < limbs; ++index) {
                const u64 difference =
                    static_cast<u64>(sum.v[index]) - right.v[index] - borrow;

                out.v[index] = static_cast<u32>(difference);
                borrow       = (difference >> 32) & 1;
            }

            return out;
        }

        field multiply(const field& left, const field& right) {
            u32 t[limbs + 2]{};

            for (usz i = 0; i < limbs; ++i) {
                u64 carry = 0;

                for (usz j = 0; j < limbs; ++j) {
                    const u64 sum =
                        static_cast<u64>(left.v[j]) * right.v[i] + t[j] + carry;

                    t[j]  = static_cast<u32>(sum);
                    carry = sum >> 32;
                }

                u64 sum = static_cast<u64>(t[limbs]) + carry;

                t[limbs]     = static_cast<u32>(sum);
                t[limbs + 1] = static_cast<u32>(sum >> 32);

                // n0 = 1: the reduction factor is the low word itself.
                const u32 factor = t[0];

                carry = 0;

                for (usz j = 0; j < limbs; ++j) {
                    const u64 total =
                        static_cast<u64>(factor) * modulus[j] + t[j] + carry;

                    t[j]  = static_cast<u32>(total);
                    carry = total >> 32;
                }

                sum = static_cast<u64>(t[limbs]) + carry;

                t[limbs] = static_cast<u32>(sum);
                t[limbs + 1] += static_cast<u32>(sum >> 32);

                for (usz j = 0; j < limbs + 1; ++j) {
                    t[j] = t[j + 1];
                }

                t[limbs + 1] = 0;
            }

            field out{};

            for (usz index = 0; index < limbs; ++index) {
                out.v[index] = t[index];
            }

            if (t[limbs] != 0 || greater_equal(out, modulus_field())) {
                field reduced{};

                subtract_raw(reduced, out, modulus_field());

                return reduced;
            }

            return out;
        }

        field square(const field& value) {
            return multiply(value, value);
        }

        /// R mod p, the Montgomery representation of one.
        field montgomery_one() {
            field value{};

            value.v[0] = 1;

            for (usz bit = 0; bit < 256; ++bit) {
                value = add(value, value);
            }

            return value;
        }

        /// R^2 mod p, used to enter Montgomery form.
        field montgomery_r2() {
            field value = montgomery_one();

            for (usz bit = 0; bit < 256; ++bit) {
                value = add(value, value);
            }

            return value;
        }

        field to_montgomery(const field& value) {
            return multiply(value, montgomery_r2());
        }

        field from_montgomery(const field& value) {
            field one{};

            one.v[0] = 1;

            return multiply(value, one);
        }

        field inverse(const field& value) {
            field exponent = modulus_field();

            exponent.v[0] -= 2;

            field result = montgomery_one();
            field base   = value;

            for (usz bit = 256; bit-- > 0;) {
                result = square(result);

                if ((exponent.v[bit / 32] >> (bit % 32)) & 1)
                    result = multiply(result, base);
            }

            return result;
        }

        field triple(const field& value) {
            return add(add(value, value), value);
        }

        field octuple(const field& value) {
            field doubled = add(value, value);

            doubled = add(doubled, doubled);

            return add(doubled, doubled);
        }

        struct point {
            field x;
            field y;
            field z;
            bool  infinity = true;
        };

        point point_double(const point& value) {
            if (value.infinity || is_zero(value.y))
                return {};

            const field delta = square(value.z);
            const field gamma = square(value.y);
            const field beta  = multiply(value.x, gamma);
            const field alpha =
                multiply(triple(subtract(value.x, delta)), add(value.x, delta));

            point out;

            out.infinity = false;

            const field four_beta = add(add(beta, beta), add(beta, beta));

            out.x = subtract(square(alpha), octuple(beta));
            out.z = subtract(subtract(square(add(value.y, value.z)), gamma), delta);
            out.y = subtract(multiply(alpha, subtract(four_beta, out.x)),
                             octuple(square(gamma)));

            return out;
        }

        point point_add(const point& left, const point& right) {
            if (left.infinity)
                return right;

            if (right.infinity)
                return left;

            const field z1z1 = square(left.z);
            const field z2z2 = square(right.z);
            const field u1   = multiply(left.x, z2z2);
            const field u2   = multiply(right.x, z1z1);
            const field s1   = multiply(multiply(left.y, right.z), z2z2);
            const field s2   = multiply(multiply(right.y, left.z), z1z1);
            const field h    = subtract(u2, u1);
            const field r    = subtract(s2, s1);

            if (is_zero(h)) {
                if (is_zero(r))
                    return point_double(left);

                return {};
            }

            const field i     = square(add(h, h));
            const field j     = multiply(h, i);
            const field v     = multiply(u1, i);
            const field r_two = add(r, r);

            point out;

            out.infinity = false;
            out.x        = subtract(subtract(square(r_two), j), add(v, v));
            out.y =
                subtract(multiply(r_two, subtract(v, out.x)), multiply(add(s1, s1), j));
            out.z =
                multiply(subtract(subtract(square(add(left.z, right.z)), z1z1), z2z2), h);

            return out;
        }

        /// Simple double-and-add; not constant time (the SAE exchange will
        /// need a constant-time ladder before it handles secrets).
        point point_multiply(const u8 scalar[p256_bytes], const point& base) {
            point result;

            for (usz bit = 256; bit-- > 0;) {
                result = point_double(result);

                // Scalars are big-endian byte strings.
                if ((scalar[p256_bytes - 1 - bit / 8] >> (bit % 8)) & 1)
                    result = point_add(result, base);
            }

            return result;
        }

        void to_bytes(const field& value, u8 out[p256_bytes]) {
            const field normal = from_montgomery(value);

            for (usz index = 0; index < p256_bytes; ++index) {
                const usz limb = index / 4;
                const usz byte = index % 4;

                out[p256_bytes - 1 - index] =
                    static_cast<u8>(normal.v[limb] >> (byte * 8));
            }
        }

        bool from_bytes(span<const u8> data, field& out) {
            if (data.size() != p256_bytes)
                return false;

            out = {};

            for (usz index = 0; index < p256_bytes; ++index) {
                const usz limb = index / 4;
                const usz byte = index % 4;

                out.v[limb] |= static_cast<u32>(data[p256_bytes - 1 - index])
                               << (byte * 8);
            }

            return !greater_equal(out, modulus_field());
        }

        field curve_b_field() {
            field value{};

            for (usz index = 0; index < limbs; ++index) {
                value.v[index] = curve_b[index];
            }

            return value;
        }

        bool affine_on_curve(const field& x, const field& y) {
            const field x_mont = to_montgomery(x);
            const field y_mont = to_montgomery(y);

            const field left  = square(y_mont);
            field       right = multiply(square(x_mont), x_mont);

            right = subtract(right, triple(x_mont));
            right = add(right, to_montgomery(curve_b_field()));

            for (usz index = 0; index < limbs; ++index) {
                if (left.v[index] != right.v[index])
                    return false;
            }

            return true;
        }
    } // namespace

    bool p256_from_bytes(span<const u8> x, span<const u8> y, p256_point& out) {
        out = {};

        if (x.size() != p256_bytes)
            return false;

        if (y.size() == 0) {
            out.infinity = true;

            return true;
        }

        field fx;
        field fy;

        if (!from_bytes(x, fx) || !from_bytes(y, fy) || !affine_on_curve(fx, fy))
            return false;

        for (usz index = 0; index < p256_bytes; ++index) {
            out.x[index] = x[index];
            out.y[index] = y[index];
        }

        return true;
    }

    void p256_to_bytes(const p256_point& in, u8 x[p256_bytes], u8 y[p256_bytes]) {
        for (usz index = 0; index < p256_bytes; ++index) {
            x[index] = in.x[index];
            y[index] = in.y[index];
        }
    }

    bool p256_is_on_curve(const p256_point& point) {
        if (point.infinity)
            return true;

        field x;
        field y;

        return from_bytes(span<const u8>(point.x, p256_bytes), x) &&
               from_bytes(span<const u8>(point.y, p256_bytes), y) &&
               affine_on_curve(x, y);
    }

    bool p256_multiply(const u8 scalar[p256_bytes], const p256_point& target,
                       p256_point& out) {
        if (!p256_is_on_curve(target))
            return false;

        if (target.infinity) {
            out          = {};
            out.infinity = true;

            return true;
        }

        field x;
        field y;

        (void) from_bytes(span<const u8>(target.x, p256_bytes), x);
        (void) from_bytes(span<const u8>(target.y, p256_bytes), y);

        point base;

        base.x        = to_montgomery(x);
        base.y        = to_montgomery(y);
        base.z        = montgomery_one();
        base.infinity = false;

        const point result = point_multiply(scalar, base);

        out = {};

        if (result.infinity) {
            out.infinity = true;

            return true;
        }

        const field z_inverse  = inverse(result.z);
        const field z_inverse2 = square(z_inverse);

        to_bytes(multiply(result.x, z_inverse2), out.x);
        to_bytes(multiply(result.y, multiply(z_inverse2, z_inverse)), out.y);

        return true;
    }

    bool p256_add(const p256_point& left, const p256_point& right, p256_point& out) {
        if (left.infinity) {
            out = right;

            return true;
        }

        if (right.infinity) {
            out = left;

            return true;
        }

        if (!p256_is_on_curve(left) || !p256_is_on_curve(right))
            return false;

        field lx;
        field ly;
        field rx;
        field ry;

        (void) from_bytes(span<const u8>(left.x, p256_bytes), lx);
        (void) from_bytes(span<const u8>(left.y, p256_bytes), ly);
        (void) from_bytes(span<const u8>(right.x, p256_bytes), rx);
        (void) from_bytes(span<const u8>(right.y, p256_bytes), ry);

        point a;

        a.x        = to_montgomery(lx);
        a.y        = to_montgomery(ly);
        a.z        = montgomery_one();
        a.infinity = false;

        point b;

        b.x        = to_montgomery(rx);
        b.y        = to_montgomery(ry);
        b.z        = montgomery_one();
        b.infinity = false;

        const point result = point_add(a, b);

        out = {};

        if (result.infinity) {
            out.infinity = true;

            return true;
        }

        const field z_inverse  = inverse(result.z);
        const field z_inverse2 = square(z_inverse);

        to_bytes(multiply(result.x, z_inverse2), out.x);
        to_bytes(multiply(result.y, multiply(z_inverse2, z_inverse)), out.y);

        return true;
    }
} // namespace astia::wifi
