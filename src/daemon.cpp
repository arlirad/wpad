#include "daemon.hpp"

#include <astia/api/wifi.h>

#include "connect.hpp"
#include "netlink.hpp"
#include <sys/socket.h>
#include <sys/un.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace wpad {
    namespace {
        bool take(const char*& cursor, char* out, astia::usz capacity) {
            while (*cursor == ' ') {
                ++cursor;
            }

            if (*cursor == '\0')
                return false;

            astia::usz length = 0;

            while (cursor[length] != '\0' && cursor[length] != ' ') {
                ++length;
            }

            if (length >= capacity)
                return false;

            for (astia::usz index = 0; index < length; ++index) {
                out[index] = cursor[index];
            }

            out[length] = '\0';
            cursor += length;

            return true;
        }

        bool fill_address(sockaddr_un& address, const char* path) {
            const astia::usz length = strlen(path);

            if (length >= sizeof address.sun_path)
                return false;

            address.sun_family = AF_UNIX;

            for (astia::usz index = 0; index < length; ++index) {
                address.sun_path[index] = path[index];
            }

            return true;
        }

        /// Returns true when the daemon should stop.
        bool handle_control(int client, const char* line) {
            const control_command command = parse_control(line);

            switch (command.kind) {
            case control_kind::ping:
                (void) write(client, "pong\n", 5);

                return false;
            case control_kind::quit:
                (void) write(client, "bye\n", 4);

                return true;
            case control_kind::connect: {
                netlink link;

                int status = 1;

                if (link.open())
                    status = connect_network(link, command.index, command.ssid,
                                             command.passphrase);

                char reply[32]{};

                snprintf(reply, sizeof reply, "rc=%d\n", status);
                (void) write(client, reply, strlen(reply));

                return false;
            }
            case control_kind::invalid:
                break;
            }

            (void) write(client, "invalid\n", 8);

            return false;
        }
    } // namespace

    control_command parse_control(const char* line) {
        control_command result{};

        if (line == nullptr)
            return result;

        const char* cursor = line;

        char verb[8]{};

        if (!take(cursor, verb, sizeof verb))
            return result;

        if (strcmp(verb, "ping") == 0) {
            result.kind = control_kind::ping;

            return result;
        }

        if (strcmp(verb, "quit") == 0) {
            result.kind = control_kind::quit;

            return result;
        }

        if (strcmp(verb, "connect") != 0)
            return result;

        char index_text[12]{};

        if (!take(cursor, index_text, sizeof index_text) ||
            !take(cursor, result.ssid, sizeof result.ssid) ||
            !take(cursor, result.passphrase, sizeof result.passphrase))
            return result;

        char* end = nullptr;

        const unsigned long index = strtoul(index_text, &end, 10);

        if (end == index_text || *end != '\0')
            return result;

        result.index = static_cast<astia::u32>(index);
        result.kind  = control_kind::connect;

        return result;
    }

    int serve(const char* path) {
        (void) unlink(path);

        const int listener = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listener < 0) {
            printf("wpad: control socket failed\n");

            return 1;
        }

        sockaddr_un address{};

        if (!fill_address(address, path) ||
            bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof address) !=
                0 ||
            listen(listener, 4) != 0) {
            printf("wpad: cannot listen on %s\n", path);
            (void) close(listener);

            return 1;
        }

        printf("wpad: serving on %s\n", path);

        while (true) {
            const int client = accept(listener, nullptr, nullptr);
            if (client < 0)
                continue;

            char line[256]{};

            const long length = read(client, line, sizeof line - 1);

            if (length <= 0) {
                (void) close(client);

                continue;
            }

            const bool stop = handle_control(client, line);

            (void) close(client);

            if (stop)
                break;
        }

        (void) close(listener);
        (void) unlink(path);

        return 0;
    }

    int control(const char* path, const char* line) {
        const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
            return 1;

        sockaddr_un address{};

        if (!fill_address(address, path) ||
            connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof address) !=
                0) {
            printf("wpad: cannot reach %s\n", path);
            (void) close(fd);

            return 1;
        }

        (void) write(fd, line, strlen(line));

        char       reply[256]{};
        const long length = read(fd, reply, sizeof reply - 1);

        if (length > 0)
            printf("%s", reply);

        (void) close(fd);

        return 0;
    }
} // namespace wpad
