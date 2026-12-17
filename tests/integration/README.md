#hwsim integration test

Boots the Astia kernel in QEMU and drives wpad against the
    kernel's simulated AP(`astia - secure`, WPA2 - PSK `secret123`)
        .No physical card is involved.

```sh ASTIA_KERNEL = / path / to / kernel WPAD_BIN = / path / to / wpad./ tests
                                                          / integration / run
                                                      - hwsim.sh
```

`ASTIA_KERNEL` must be the Astia kernel worktree containing `.harness / run.sh`;
`WPAD_BIN` defaults to `build / bin / wpad`.The harness reuses
`HARNESS_BUILD`, `HARNESS_UKI`, `HARNESS_ROOT` and `HARNESS_RUN` when set.

                                     ##Current status

                                         The end -
                                     to -
                                     end flow passes against hwsim
    : `wpad                                                  handshake 0 astia -
    secure secret123` completes the 4 - way handshake,
    installs the keys and the hook          prints `E2E
    : rc =
          0`.It depends on the netlink group subscription using the
              kernel's address layout: with the family repeated in the payload the kernel read
                  the group mask two bytes late and
          EAPOL events were never delivered.
