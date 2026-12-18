#include "daemon.hpp"

#include <astia/api/wifi.h>

#include "connect.hpp"
#include "netlink.hpp"
#include "requests.hpp"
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

        /// Fill `reply` for one control line.  Returns true to stop serving.
        bool handle_control(const char* line, char* reply, astia::usz capacity,
                            connection_state& state) {
            const control_command command = parse_control(line);

            switch (command.kind) {
            case control_kind::ping:
                snprintf(reply, capacity, "pong\n");

                return false;
            case control_kind::quit:
                snprintf(reply, capacity, "bye\n");

                return true;
            case control_kind::connect: {
                netlink link;

                int status = 1;

                for (astia::u32 attempt = 0; attempt < 3; ++attempt) {
                    if (!link.open())
                        break;

                    status = connect_network(link, command.index, command.ssid,
                                             command.passphrase);
                    if (status == 0)
                        break;

                    usleep(reconnect_delay_ms(attempt) * 1000);
                }

                if (status == 0)
                    state.note_connected(command.index, command.ssid);

                snprintf(reply, capacity, "rc=%d\n", status);

                return false;
            }
            case control_kind::disconnect: {
                netlink link;

                int status = 1;

                if (link.open()) {
                    const astia_wifi_interface request = make_interface(command.index);

                    status = link.send(ASTIA_NL_WIFI_DISCONNECT,
                                       astia::span<const astia::u8>(
                                           reinterpret_cast<const astia::u8*>(&request),
                                           sizeof request))
                                 ? 0
                                 : 1;
                }

                state.note_disconnected();

                snprintf(reply, capacity, "rc=%d\n", status);

                return false;
            }
            case control_kind::status:
                if (state.connected)
                    snprintf(reply, capacity, "connected %u %s\n",
                             static_cast<unsigned>(state.index), state.ssid);

                else
                    snprintf(reply, capacity, "disconnected\n");

                return false;
            case control_kind::invalid:
                break;
            }

            snprintf(reply, capacity, "invalid\n");

            return false;
        }
    } // namespace

    control_command parse_control(const char* line) {
        control_command result{};

        if (line == nullptr)
            return result;

        const char* cursor = line;

        char verb[16]{};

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

        if (strcmp(verb, "status") == 0) {
            result.kind = control_kind::status;

            return result;
        }

        if (strcmp(verb, "disconnect") == 0) {
            char index_text[12]{};

            if (!take(cursor, index_text, sizeof index_text))
                return result;

            char* end = nullptr;

            const unsigned long index = strtoul(index_text, &end, 10);

            if (end == index_text || *end != '\0')
                return result;

            result.index = static_cast<astia::u32>(index);
            result.kind  = control_kind::disconnect;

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

        const int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (fd < 0) {
            printf("wpad: control socket failed\n");

            return 1;
        }

        sockaddr_un address{};

        if (!fill_address(address, path) ||
            bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0) {
            printf("wpad: cannot bind %s\n", path);
            (void) close(fd);

            return 1;
        }

        printf("wpad: serving on %s\n", path);

        while (true) {
            char line[256]{};

            sockaddr_un client{};
            socklen_t   client_length = sizeof client;

            const long length =
                recvfrom(fd, line, sizeof line - 1, 0,
                         reinterpret_cast<sockaddr*>(&client), &client_length);

            if (length <= 0)
                continue;

            char reply[64]{};

            connection_state state;

            const bool stop = handle_control(line, reply, sizeof reply, state);

            (void) sendto(fd, reply, strlen(reply), 0,
                          reinterpret_cast<const sockaddr*>(&client), client_length);

            if (stop)
                break;
        }

        (void) close(fd);
        (void) unlink(path);

        return 0;
    }

    void connection_state::note_connected(astia::u32 radio, const char* name) {
        connected = true;
        index     = radio;

        snprintf(ssid, sizeof ssid, "%s", name != nullptr ? name : "");
    }

    void connection_state::note_disconnected() {
        connected = false;
        index     = 0;
        ssid[0]   = '\0';
    }

    astia::usz connection_state::describe(char* out, astia::usz capacity) const {
        if (out == nullptr || capacity == 0)
            return 0;

        const int written = connected ? snprintf(out, capacity, "connected %u %s\n",
                                                 static_cast<unsigned>(index), ssid)
                                      : snprintf(out, capacity, "disconnected\n");
        if (written <= 0)
            return 0;

        return static_cast<astia::usz>(written) < capacity
                   ? static_cast<astia::usz>(written)
                   : capacity - 1;
    }

    astia::u32 reconnect_delay_ms(astia::u32 attempt) {
        const astia::u32 delay = 100u << (attempt < 5 ? attempt : 5);

        return delay < 2000 ? delay : 2000;
    }

    int control(const char* path, const char* line) {
        const int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (fd < 0)
            return 1;

        char local_path[64]{};

        sockaddr_un local{};

        snprintf(local_path, sizeof local_path, "/tmp/wpad-client-%d",
                 static_cast<int>(getpid()));
        (void) unlink(local_path);

        if (!fill_address(local, local_path) ||
            bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof local) != 0) {
            printf("wpad: cannot bind client socket\n");
            (void) close(fd);

            return 1;
        }

        sockaddr_un server{};

        if (!fill_address(server, path) ||
            sendto(fd, line, strlen(line), 0, reinterpret_cast<const sockaddr*>(&server),
                   sizeof server) < 0) {
            printf("wpad: cannot reach %s\n", path);
            (void) close(fd);
            (void) unlink(local_path);

            return 1;
        }

        char       reply[256]{};
        const long length = recvfrom(fd, reply, sizeof reply - 1, 0, nullptr, nullptr);

        if (length > 0)
            printf("%s", reply);

        (void) close(fd);
        (void) unlink(local_path);

        return 0;
    }
} // namespace wpad
