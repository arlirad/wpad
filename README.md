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
