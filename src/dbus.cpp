#include "dbus.hpp"

#include <astia/api/wifi.h>
#include <astia/span.hpp>

#include "connect.hpp"
#include "netlink.hpp"
#include "requests.hpp"
#include "selection.hpp"
#include <dbus/dbus.h>

#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace wpad {
    namespace {
        constexpr const char* bus_name       = "org.astia.wpad";
        constexpr const char* object_path    = "/org/astia/wpad";
        constexpr const char* interface_name = "org.astia.wpad";

        char connection_state[16] = "idle";

        struct scan_collector {
            static constexpr astia::usz capacity = 32;

            astia_wifi_bss rows[capacity];
            astia::usz     count = 0;
        };

        int collect_bss(void*                        context, const astia_nlmsghdr&,
                        astia::span<const astia::u8> body) {
            auto& collector = *static_cast<scan_collector*>(context);

            if (collector.count == scan_collector::capacity ||
                body.size() < sizeof(astia_wifi_bss))
                return 0;

            memcpy(&collector.rows[collector.count], body.data(), sizeof(astia_wifi_bss));
            ++collector.count;

            return 0;
        }

        void set_state(DBusConnection* connection, const char* state) {
            astia::usz length = 0;

            while (state[length] != '\0' && length + 1 < sizeof connection_state) {
                connection_state[length] = state[length];

                ++length;
            }

            connection_state[length] = '\0';

            DBusMessage* signal =
                dbus_message_new_signal(object_path, interface_name, "StateChanged");
            const char* text = state;

            dbus_message_append_args(signal, DBUS_TYPE_STRING, &text, DBUS_TYPE_INVALID);
            dbus_connection_send(connection, signal, nullptr);
            dbus_connection_flush(connection);
            dbus_message_unref(signal);
        }

        void send_reply(DBusConnection* connection, DBusMessage* reply) {
            dbus_connection_send(connection, reply, nullptr);
            dbus_connection_flush(connection);
            dbus_message_unref(reply);
        }

        void crash_handler(int number, siginfo_t* info, void*) {
            char text[256]{};
            int  length = snprintf(text, sizeof text, "wpad: signal %d at %p\n", number,
                                  info != nullptr ? info->si_addr : nullptr);

            (void) write(2, text, static_cast<unsigned>(length));

            struct {
                const char* name;
                void*       address;
            } const probes[] = {
                {"append_args", dlsym(RTLD_DEFAULT, "dbus_message_append_args")},
                {"send", dlsym(RTLD_DEFAULT, "dbus_connection_send")},
                {"flush", dlsym(RTLD_DEFAULT, "dbus_connection_flush")},
                {"malloc", dlsym(RTLD_DEFAULT, "malloc")},
            };

            for (const auto& probe : probes) {
                length = snprintf(
                    text, sizeof text, "  %s=%p delta=%ld\n", probe.name, probe.address,
                    static_cast<long>(reinterpret_cast<unsigned long>(info->si_addr) -
                                      reinterpret_cast<unsigned long>(probe.address)));

                (void) write(2, text, static_cast<unsigned>(length));
            }

            _exit(139);
        }

        void install_crash_handler() {
            struct sigaction action = {};

            action.sa_sigaction = crash_handler;
            action.sa_flags     = SA_SIGINFO;

            (void) sigaction(SIGSEGV, &action, nullptr);
            (void) sigaction(SIGILL, &action, nullptr);
            (void) sigaction(SIGBUS, &action, nullptr);
        }

        DBusHandlerResult handle(DBusConnection* connection, DBusMessage* message,
                                 void* user_data) {
            (void) user_data;

            printf("wpad: method %s path %s\n", dbus_message_get_member(message),
                   dbus_message_get_path(message));

            if (!dbus_message_has_path(message, object_path))
                return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;

            if (dbus_message_is_method_call(message, interface_name, "Status")) {
                DBusMessage* reply = dbus_message_new_method_return(message);
                const char*  text  = connection_state;

                dbus_message_append_args(reply, DBUS_TYPE_STRING, &text,
                                         DBUS_TYPE_INVALID);
                send_reply(connection, reply);

                return DBUS_HANDLER_RESULT_HANDLED;
            }

            if (dbus_message_is_method_call(message, interface_name, "Ping")) {
                DBusMessage* reply = dbus_message_new_method_return(message);

                const char* text = "pong";

                dbus_message_append_args(reply, DBUS_TYPE_STRING, &text,
                                         DBUS_TYPE_INVALID);
                dbus_connection_send(connection, reply, nullptr);
                dbus_connection_flush(connection);
                dbus_message_unref(reply);

                return DBUS_HANDLER_RESULT_HANDLED;
            }

            if (dbus_message_is_method_call(message, interface_name, "Scan")) {
                astia::u32 index = 0;

                if (!dbus_message_get_args(message, nullptr, DBUS_TYPE_UINT32, &index,
                                           DBUS_TYPE_INVALID))
                    return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;

                scan_collector scanned;
                netlink        link;

                const astia_wifi_interface selector = wpad::make_interface(index);

                const astia::span<const astia::u8> selector_body(
                    reinterpret_cast<const astia::u8*>(&selector), sizeof selector);

                if (link.open())
                    (void) link.dump(ASTIA_NL_WIFI_GET_SCAN, collect_bss, &scanned,
                                     selector_body);

                DBusMessage* reply = dbus_message_new_method_return(message);
                if (reply == nullptr)
                    return DBUS_HANDLER_RESULT_NEED_MEMORY;

                DBusMessageIter array;
                DBusMessageIter items;

                dbus_message_iter_init_append(reply, &array);
                dbus_message_iter_open_container(&array, DBUS_TYPE_ARRAY, "s", &items);

                for (astia::usz row = 0; row < scanned.count; ++row) {
                    char line[64];

                    (void) format_bss(scanned.rows[row], line, sizeof line);

                    const char* pointer = line;

                    dbus_message_iter_append_basic(&items, DBUS_TYPE_STRING, &pointer);
                }

                dbus_message_iter_close_container(&array, &items);
                send_reply(connection, reply);

                return DBUS_HANDLER_RESULT_HANDLED;
            }

            if (dbus_message_is_method_call(message, interface_name, "Connect")) {
                DBusError     error;
                dbus_uint32_t index      = 0;
                const char*   ssid       = nullptr;
                const char*   passphrase = nullptr;

                dbus_error_init(&error);

                if (!dbus_message_get_args(message, &error, DBUS_TYPE_UINT32, &index,
                                           DBUS_TYPE_STRING, &ssid, DBUS_TYPE_STRING,
                                           &passphrase, DBUS_TYPE_INVALID)) {
                    printf("wpad: bad Connect arguments: %s\n", error.message);
                    dbus_error_free(&error);

                    return DBUS_HANDLER_RESULT_HANDLED;
                }

                netlink link;

                int status = 1;

                if (link.open())
                    status = connect_network(link, index, ssid, passphrase);

                set_state(connection, status == 0 ? "connected" : "failed");

                DBusMessage* reply = dbus_message_new_method_return(message);

                dbus_message_append_args(reply, DBUS_TYPE_INT32, &status,
                                         DBUS_TYPE_INVALID);
                dbus_connection_send(connection, reply, nullptr);
                dbus_connection_flush(connection);
                dbus_message_unref(reply);

                return DBUS_HANDLER_RESULT_HANDLED;
            }

            if (dbus_message_is_method_call(message, interface_name, "Disconnect")) {
                dbus_uint32_t index = 0;

                dbus_message_get_args(message, nullptr, DBUS_TYPE_UINT32, &index,
                                      DBUS_TYPE_INVALID);

                int status = 0;

                netlink              link;
                astia_wifi_interface request{};

                request.index = index;

                if (!link.open() ||
                    !link.send(ASTIA_NL_WIFI_DISCONNECT,
                               astia::span<const astia::u8>(
                                   reinterpret_cast<const astia::u8*>(&request),
                                   sizeof request)))
                    status = 1;

                DBusMessage* reply = dbus_message_new_method_return(message);

                dbus_message_append_args(reply, DBUS_TYPE_INT32, &status,
                                         DBUS_TYPE_INVALID);
                dbus_connection_send(connection, reply, nullptr);
                dbus_connection_flush(connection);
                dbus_message_unref(reply);

                return DBUS_HANDLER_RESULT_HANDLED;
            }

            return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
        }
    } // namespace

    int serve_dbus() {
        install_crash_handler();

        DBusError error;

        dbus_error_init(&error);

        DBusConnection* connection = dbus_bus_get(DBUS_BUS_SYSTEM, &error);
        if (connection == nullptr) {
            printf("wpad: system bus unavailable: %s\n", error.message);
            dbus_error_free(&error);

            return 1;
        }

        if (dbus_bus_request_name(connection, bus_name, DBUS_NAME_FLAG_REPLACE_EXISTING,
                                  &error) < 0) {
            printf("wpad: cannot own %s: %s\n", bus_name, error.message);
            dbus_error_free(&error);

            return 1;
        }

        dbus_connection_add_filter(connection, handle, nullptr, nullptr);

        printf("wpad: serving %s on %s\n", bus_name, object_path);

        while (dbus_connection_read_write_dispatch(connection, -1)) {
        }

        return 0;
    }

    int dbus_selftest() {
        printf("selftest: begin\n");

        DBusMessage* call =
            dbus_message_new_method_call(bus_name, object_path, interface_name, "Ping");
        if (call == nullptr) {
            printf("call null\n");

            return 1;
        }

        dbus_message_set_serial(call, 1);

        printf("selftest: call ok\n");

        DBusMessage* reply = dbus_message_new_method_return(call);
        if (reply == nullptr) {
            printf("reply null\n");

            return 1;
        }

        const dbus_int32_t number = 1;

        if (!dbus_message_append_args(reply, DBUS_TYPE_INT32, &number, DBUS_TYPE_INVALID))
            printf("int failed\n");
        else
            printf("int ok\n");

        const char* literal = "pong";

        if (!dbus_message_append_args(reply, DBUS_TYPE_STRING, &literal,
                                      DBUS_TYPE_INVALID))
            printf("literal failed\n");
        else
            printf("literal ok\n");

        if (!dbus_message_append_args(reply, DBUS_TYPE_STRING, "direct",
                                      DBUS_TYPE_INVALID))
            printf("direct failed\n");
        else
            printf("direct ok\n");

        char buffer[5] = {'p', 'o', 'n', 'g', 0};

        const char* from_buffer = buffer;

        if (!dbus_message_append_args(reply, DBUS_TYPE_STRING, &from_buffer,
                                      DBUS_TYPE_INVALID))
            printf("buffer failed\n");
        else
            printf("buffer ok\n");

        if (!dbus_message_append_args(reply, DBUS_TYPE_INT32, &number, DBUS_TYPE_INVALID))
            printf("second int failed\n");
        else
            printf("second int ok\n");

        return 0;
    }

    int call_dbus(const char* method, astia::u32 index, const char* ssid,
                  const char* passphrase) {
        install_crash_handler();

        DBusError error;

        dbus_error_init(&error);

        DBusConnection* connection = dbus_bus_get(DBUS_BUS_SYSTEM, &error);
        if (connection == nullptr) {
            printf("wpad: system bus unavailable: %s\n", error.message);
            dbus_error_free(&error);

            return 1;
        }

        DBusMessage* message =
            dbus_message_new_method_call(bus_name, object_path, interface_name, method);
        if (message == nullptr)
            return 1;

        dbus_uint32_t bus_index = index;

        if (strcmp(method, "Connect") == 0)
            dbus_message_append_args(message, DBUS_TYPE_UINT32, &bus_index,
                                     DBUS_TYPE_STRING, &ssid, DBUS_TYPE_STRING,
                                     &passphrase, DBUS_TYPE_INVALID);
        else if (strcmp(method, "Disconnect") == 0 || strcmp(method, "Scan") == 0)
            dbus_message_append_args(message, DBUS_TYPE_UINT32, &bus_index,
                                     DBUS_TYPE_INVALID);

        DBusMessage* reply =
            dbus_connection_send_with_reply_and_block(connection, message, 5000, &error);

        dbus_message_unref(message);

        if (reply == nullptr) {
            printf("wpad: call failed: %s\n", error.message);
            dbus_error_free(&error);

            return 1;
        }

        DBusMessageIter reply_iter;

        if (dbus_message_iter_init(reply, &reply_iter) &&
            dbus_message_iter_get_arg_type(&reply_iter) == DBUS_TYPE_ARRAY) {
            DBusMessageIter items;

            dbus_message_iter_recurse(&reply_iter, &items);

            while (dbus_message_iter_get_arg_type(&items) == DBUS_TYPE_STRING) {
                const char* text = nullptr;

                dbus_message_iter_get_basic(&items, &text);
                printf("%s\n", text);
                dbus_message_iter_next(&items);
            }
        }
        else if (dbus_message_get_args(reply, nullptr, DBUS_TYPE_INT32, &bus_index,
                                       DBUS_TYPE_INVALID)) {
            printf("rc=%d\n", static_cast<int>(bus_index));
        }
        else {
            const char* text = nullptr;

            if (dbus_message_get_args(reply, nullptr, DBUS_TYPE_STRING, &text,
                                      DBUS_TYPE_INVALID))
                printf("%s\n", text);
        }

        dbus_message_unref(reply);

        return 0;
    }
} // namespace wpad
