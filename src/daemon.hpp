#pragma once

#include <astia/common.hpp>

namespace wpad {
    inline constexpr const char* control_path = "/run/wpad.sock";

    enum class control_kind : astia::u8 {
        invalid,
        ping,
        quit,
        connect,
        disconnect,
        status,
    };

    /// One decoded control line.
    struct control_command {
        control_kind kind  = control_kind::invalid;
        astia::u32   index = 0;
        char         ssid[33]{};
        char         passphrase[65]{};
    };

    /// Parse "ping", "quit", "status", "disconnect <ifindex>" or
    /// "connect <ifindex> <ssid> <passphrase>".
    control_command parse_control(const char* line);

    /// Backoff before retrying a connection, in milliseconds.
    astia::u32 reconnect_delay_ms(astia::u32 attempt);

    /// What the daemon knows about the last connection.
    struct connection_state {
        bool       connected = false;
        astia::u32 index     = 0;
        char       ssid[33]{};

        void note_connected(astia::u32 radio, const char* name);
        void note_disconnected();
        /// Render the "status" reply; returns the bytes written.
        astia::usz describe(char* out, astia::usz capacity) const;
    };

    /// Serve control connections on the unix socket at `path` until a
    /// "quit" request arrives.
    int serve(const char* path);

    /// Send one control line to a running daemon and print its reply.
    int control(const char* path, const char* line);
} // namespace wpad
