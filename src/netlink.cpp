#include "netlink.hpp"

#include <sys/socket.h>

#include <string.h>
#include <unistd.h>

namespace {
    constexpr astia::u32 netlink_sequence = 1;
    constexpr astia::usz message_max      = 4096;
} // namespace

namespace wpad {
    netlink::~netlink() {
        if (_fd >= 0)
            (void) close(_fd);
    }

    bool netlink::open() {
        _fd = socket(AF_NETLINK, SOCK_DGRAM, 0);

        return _fd >= 0;
    }

    bool netlink::subscribe(astia::u32 groups) {
        if (_fd < 0)
            return false;

        // The Astia libc forwards an AF_NETLINK address starting after
        // sa_family, while the kernel decodes an astia_sockaddr_nl whose
        // first field is the family.  Repeating the family makes both sides
        // agree without a libc change.  The bytes are built in an aligned
        // buffer because the kernel-side struct must not be packed.
        astia_sockaddr_nl inner{};

        inner.nl_family = AF_NETLINK;
        inner.nl_groups = groups;

        const unsigned short family = AF_NETLINK;

        alignas(astia_sockaddr_nl) unsigned char address[sizeof family + sizeof inner];

        memcpy(address, &family, sizeof family);
        memcpy(address + sizeof family, &inner, sizeof inner);

        return bind(_fd, reinterpret_cast<const sockaddr*>(address), sizeof address) == 0;
    }

    bool netlink::send(astia::u16 type, astia::span<const astia::u8> body) {
        if (_fd < 0 || body.size() > message_max)
            return false;

        astia::u8      buffer[message_max + sizeof(astia_nlmsghdr)];
        astia_nlmsghdr header{};

        header.length = static_cast<astia::u32>(sizeof header + body.size());
        header.type   = type;
        header.seq    = netlink_sequence;

        memcpy(buffer, &header, sizeof header);

        if (!body.empty())
            memcpy(buffer + sizeof header, body.data(), body.size());

        astia_sockaddr_nl destination{};

        destination.nl_family = AF_NETLINK;

        const long sent =
            sendto(_fd, buffer, header.length, 0,
                   reinterpret_cast<const sockaddr*>(&destination), sizeof destination);

        return sent == static_cast<long>(header.length);
    }

    bool netlink::receive(astia::u8* buffer, astia::usz capacity,
                          astia_nlmsghdr& header) {
        if (_fd < 0)
            return false;

        const long received = recvfrom(_fd, buffer, capacity, 0, nullptr, nullptr);

        if (received < static_cast<long>(sizeof header))
            return false;

        memcpy(&header, buffer, sizeof header);

        return header.length >= sizeof header &&
               header.length <= static_cast<astia::u32>(received);
    }

    int netlink::expect_ack() {
        astia::u8      buffer[256];
        astia_nlmsghdr header{};

        if (!receive(buffer, sizeof buffer, header))
            return -1;

        if (header.type != ASTIA_NLMSG_ERROR ||
            header.length < sizeof header + sizeof(astia_nlmsgerr))
            return -1;

        astia_nlmsgerr error{};

        memcpy(&error, buffer + sizeof header, sizeof error);

        return error.error;
    }

    int netlink::dump(astia::u16 type, dump_callback callback, void* context) {
        if (!send(type, astia::span<const astia::u8>()))
            return -1;

        while (true) {
            astia::u8      buffer[1024];
            astia_nlmsghdr header{};

            if (!receive(buffer, sizeof buffer, header))
                return -1;

            if (header.type == ASTIA_NLMSG_DONE)
                return 0;

            if (header.type == ASTIA_NLMSG_ERROR) {
                astia_nlmsgerr error{};

                if (header.length >= sizeof header + sizeof error)
                    memcpy(&error, buffer + sizeof header, sizeof error);

                return error.error != 0 ? error.error : -1;
            }

            const astia::usz body_length = header.length - sizeof header;

            if (callback != nullptr) {
                const int result = callback(
                    context, header,
                    astia::span<const astia::u8>(buffer + sizeof header, body_length));
                if (result < 0)
                    return result;
            }
        }
    }
} // namespace wpad
