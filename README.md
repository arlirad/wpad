# wpad

Wi-Fi supplicant for Astia: WPA2-PSK key derivation, EAPOL-Key framing and
the four-way handshake, plus (eventually) the daemon that drives the kernel
Wi-Fi control plane.

The supplicant core is freestanding C++20 and host-tested:

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

## Status

- Supplicant core: WPA2-PSK key derivation, EAPOL-Key framing, four-way
  handshake, AES key wrap/unwrap. Host-tested against the 802.11i, RFC 2202,
  FIPS-197 and RFC 3394 vectors.
- SAE (WPA3) groundwork: SHA-256/HMAC, P-256 arithmetic, and the Dragonfly
  password element plus commit/confirm exchange from RFC 7664.
- Control interfaces:
  - `wpad handshake <if> <ssid> <passphrase>` - one-shot connect.
  - `wpad serve [socket]` + `wpad ctl <command>` - daemon over an AF_UNIX
    datagram socket (`/run/wpad.sock`). This is the working path; `netctl
    wifi connect` drives it.
  - `wpad dbus` + `wpad dbus-ctl ...` - experimental D-Bus backend
    (`org.astia.wpad`, built with `ASTIA_DBUS=1`). The service registers and
    receives calls, but the reply path currently faults in the guest, so the
    datagram interface remains the supported one.

Build for Astia with `ASTIA_SYSROOT=<dev-initrd root> ./build.sh`
(add `ASTIA_DBUS=1` for the D-Bus backend).
