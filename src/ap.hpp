#pragma once

#include <astia/common.hpp>

#include "handshake.hpp"

namespace wpad {
    /// Start an AP and serve its authenticator until the process is killed.
    int serve_ap(astia::u32 index, const char* ssid, const char* passphrase,
                 astia::u16 channel);

    /// Fixed table of per-station AP authenticators.
    class ap_sessions {
        public:
        static constexpr astia::usz capacity = 4;

        struct session {
            bool                      used = false;
            astia::u8                 address[6]{};
            astia::wifi::handshake_ap authenticator;
        };

        /// Find or take the slot for `address`; nullptr when full.
        session* acquire(const astia::u8 address[6]);

        /// Find the slot for `address`; nullptr when absent.
        session* find(const astia::u8 address[6]);

        /// Free the slot for `address`.
        bool release(const astia::u8 address[6]);

        astia::usz used() const;

        session& at(astia::usz index) {
            return _sessions[index];
        }

        const session& at(astia::usz index) const {
            return _sessions[index];
        }

        private:
        session _sessions[capacity];
    };
} // namespace wpad
