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

        /// Order of the generator, little-endian limbs.
        constexpr u32 group_order[limbs] = {0xfc632551u, 0xf3b9cac2u, 0xa7179e84u,
                                            0xbce6faadu, 0xffffffffu, 0xffffffffu,
                                            0u,          0xffffffffu};

        field field_from_limbs(const u32 source[limbs]) {
            field value{};

            for (usz index = 0; index < limbs; ++index) {
                value.v[index] = source[index];
            }

            return value;
        }

        bool equal_field(const field& left, const field& right) {
            for (usz index = 0; index < limbs; ++index) {
                if (left.v[index] != right.v[index])
                    return false;
            }

            return true;
        }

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

        /// Big-endian bytes of a plain (non-Montgomery) field value.
        void to_bytes_raw(const field& value, u8 out[p256_bytes]) {
            for (usz index = 0; index < p256_bytes; ++index) {
                const usz limb = index / 4;
                const usz byte = index % 4;

                out[p256_bytes - 1 - index] =
                    static_cast<u8>(value.v[limb] >> (byte * 8));
            }
        }

        void to_bytes(const field& value, u8 out[p256_bytes]) {
            to_bytes_raw(from_montgomery(value), out);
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

        /// x^3 - 3x + b in Montgomery form.
        field curve_rhs(const field& x) {
            field rhs = multiply(square(x), x);

            rhs = subtract(rhs, triple(x));

            return add(rhs, to_montgomery(curve_b_field()));
        }

        field power(field base, const field& exponent) {
            field result = montgomery_one();

            for (usz bit = 256; bit-- > 0;) {
                result = square(result);

                if ((exponent.v[bit / 32] >> (bit % 32)) & 1)
                    result = multiply(result, base);
            }

            return result;
        }

        /// (p + 1) / 4; p is 3 mod 4, so a square root is x^((p+1)/4).
        field sqrt_exponent() {
            field exponent = modulus_field();

            u64 carry = 1;

            for (usz index = 0; index < limbs && carry != 0; ++index) {
                const u64 sum = static_cast<u64>(exponent.v[index]) + carry;

                exponent.v[index] = static_cast<u32>(sum);
                carry             = sum >> 32;
            }

            for (usz shift = 0; shift < 2; ++shift) {
                u32 carry_bit = 0;

                for (usz index = limbs; index-- > 0;) {
                    const u32 next = exponent.v[index] & 1;

                    exponent.v[index] = (exponent.v[index] >> 1) | (carry_bit << 31);
                    carry_bit         = next;
                }
            }

            return exponent;
        }

        bool affine_on_curve(const field& x, const field& y) {
            const field y_mont = to_montgomery(y);

            return equal_field(square(y_mont), curve_rhs(to_montgomery(x)));
        }

        bool greater_equal_bytes(const u8* left, const u8* right, usz length) {
            for (usz index = 0; index < length; ++index) {
                if (left[index] != right[index])
                    return left[index] > right[index];
            }

            return true;
        }

        void subtract_bytes(u8* value, const u8* modulus, usz length) {
            unsigned borrow = 0;

            for (usz index = length; index-- > 0;) {
                const unsigned difference =
                    static_cast<unsigned>(value[index]) - modulus[index] - borrow;

                value[index] = static_cast<u8>(difference);
                borrow       = (difference >> 8) & 1;
            }
        }

        /// Bitwise long division of a big-endian integer by a 256-bit modulus.
        void reduce_bytes(span<const u8> value, const u8 modulus[p256_bytes],
                          u8 out[p256_bytes]) {
            u8 remainder[p256_bytes]{};

            for (usz index = 0; index < value.size(); ++index) {
                for (u8 bit = 0x80; bit != 0; bit >>= 1) {
                    u8 carry = (value[index] & bit) != 0 ? 1 : 0;

                    for (usz position = p256_bytes; position-- > 0;) {
                        const u8 next = remainder[position] >> 7;

                        remainder[position] =
                            static_cast<u8>((remainder[position] << 1) | carry);
                        carry = next;
                    }

                    if (carry != 0 || greater_equal_bytes(remainder, modulus, p256_bytes))
                        subtract_bytes(remainder, modulus, p256_bytes);
                }
            }

            for (usz index = 0; index < p256_bytes; ++index) {
                out[index] = remainder[index];
            }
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

    bool p256_negate(const p256_point& point, p256_point& out) {
        if (point.infinity) {
            out = point;

            return true;
        }

        if (!p256_is_on_curve(point))
            return false;

        field y;

        if (!from_bytes(span<const u8>(point.y, p256_bytes), y))
            return false;

        out = point;

        to_bytes_raw(subtract(modulus_field(), y), out.y);

        return true;
    }

    bool p256_y_from_x(const u8 x[p256_bytes], u8 y[p256_bytes], bool& has_point) {
        has_point = false;

        field fx;

        if (!from_bytes(span<const u8>(x, p256_bytes), fx))
            return false;

        const field rhs  = curve_rhs(to_montgomery(fx));
        const field root = power(rhs, sqrt_exponent());

        if (!equal_field(square(root), rhs))
            return true;

        has_point = true;

        to_bytes(root, y);

        return true;
    }

    bool p256_scalar_valid(const u8 scalar[p256_bytes]) {
        field value;

        if (!from_bytes(span<const u8>(scalar, p256_bytes), value))
            return false;

        if (is_zero(value))
            return false;

        field one{};

        one.v[0] = 1;

        if (greater_equal(one, value))
            return false;

        return !greater_equal(value, field_from_limbs(group_order));
    }

    void p256_scalar_add(const u8 left[p256_bytes], const u8 right[p256_bytes],
                         u8 out[p256_bytes]) {
        u8 order[p256_bytes];

        to_bytes_raw(field_from_limbs(group_order), order);

        u8  sum[p256_bytes];
        u16 carry = 0;

        for (usz index = p256_bytes; index-- > 0;) {
            const u16 total = static_cast<u16>(left[index]) + right[index] + carry;

            sum[index] = static_cast<u8>(total);
            carry      = static_cast<u16>(total >> 8);
        }

        bool reduce = carry != 0;
        if (!reduce)
            reduce = greater_equal_bytes(sum, order, p256_bytes);

        if (reduce)
            subtract_bytes(sum, order, p256_bytes);

        for (usz index = 0; index < p256_bytes; ++index) {
            out[index] = sum[index];
        }
    }

    void p256_reduce_seed(span<const u8> value, u8 seed[p256_bytes]) {
        u8 prime[p256_bytes];
        u8 reduced[p256_bytes];

        to_bytes_raw(modulus_field(), prime);

        prime[p256_bytes - 1] -= 1;

        reduce_bytes(value, prime, reduced);

        unsigned carry = 1;

        for (usz index = p256_bytes; index-- > 0 && carry != 0;) {
            const unsigned total = reduced[index] + carry;

            reduced[index] = static_cast<u8>(total);
            carry          = total >> 8;
        }

        for (usz index = 0; index < p256_bytes; ++index) {
            seed[index] = reduced[index];
        }
    }
} // namespace astia::wifi
