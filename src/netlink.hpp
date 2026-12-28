#pragma once

#include <astia/api/netlink.h>
#include <astia/common.hpp>
#include <astia/span.hpp>

namespace wpad {
    /// Thin client for the Astia netlink socket.
    class netlink {
        public:
        using dump_callback = int (*)(void* context, const astia_nlmsghdr&,
                                      astia::span<const astia::u8>);

        netlink()                          = default;
        netlink(const netlink&)            = delete;
        netlink& operator=(const netlink&) = delete;
        ~netlink();

        bool open();

        /// Bind to netlink event groups (bits in nl_groups).
        bool subscribe(astia::u32 groups);
        bool send(astia::u16 type, astia::span<const astia::u8> body);
        bool receive(astia::u8* buffer, astia::usz capacity, astia_nlmsghdr& header);

        /// Negative errno from an ERROR reply, 0 when acknowledged.
        int expect_ack();

        /// Send a dump request and feed every row to `callback` until DONE.
        /// `body` is the optional dump request payload (e.g. the interface
        /// selector for ASTIA_NL_WIFI_GET_SCAN).
        int dump(astia::u16 type, dump_callback callback, void* context = nullptr,
                 astia::span<const astia::u8> body = {});

        private:
        int _fd = -1;
    };
} // namespace wpad
