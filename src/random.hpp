#pragma once

#include <astia/common.hpp>
#include <astia/span.hpp>

namespace wpad {
    /// Fill `out` from the kernel random source (/dev/urandom stream).
    bool random_bytes(astia::span<astia::u8> out);
} // namespace wpad
