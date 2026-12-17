#include "random.hpp"

#include <sys/random.h>

namespace wpad {
    bool random_bytes(astia::span<astia::u8> out) {
        astia::usz filled = 0;

        while (filled < out.size()) {
            const long count = getrandom(out.data() + filled, out.size() - filled, 0);
            if (count <= 0)
                return false;

            filled += static_cast<astia::usz>(count);
        }

        return true;
    }
} // namespace wpad
