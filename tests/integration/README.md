# hwsim integration test

Boots the Astia kernel in QEMU and drives wpad against the kernel's
simulated AP (`astia-secure`, WPA2-PSK `secret123`).  No physical card is
involved.

```sh
ASTIA_KERNEL=/path/to/kernel WPAD_BIN=/path/to/wpad \
    ./tests/integration/run-hwsim.sh
```

`ASTIA_KERNEL` must be the Astia kernel worktree containing `.harness/run.sh`;
`WPAD_BIN` defaults to `build/bin/wpad`.  The harness reuses
`HARNESS_BUILD`, `HARNESS_UKI`, `HARNESS_ROOT` and `HARNESS_RUN` when set.

## Current status

The harness boots and runs, but the guest handshake currently hangs: after
`CONNECT` is acknowledged no EAPOL message 1 arrives from hwsim, so the
supplicant waits forever (the D-Bus path shows the same symptom as a
timed-out `Connect` reply).  The flow was verified on an earlier kernel
revision, so this looks like an EAPOL event-delivery regression rather
than a wpad problem.
