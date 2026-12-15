# A device that stops responding (SAFETY.md D3)

A driver that disappears and a device that never answers are different failures. When the
driver exits, clients see a broken connection at once. When the device stops responding, the
driver itself is left waiting. This experiment tests the second case.

[Recorded run](../evidence/hang-run.log) · [Guest script](../tests/hang-guest.sh) ·
[Checker](../tests/check-hang.cjs) · [Test hook](../tests/admission-fault.c) ·
[The timeout in the driver](../driver/vcrypto_hw.c#L251-L306)

## How the hang is made

A test-only build of the driver (`vc-fault`, linked with `-Wl,--wrap=vq_kick`) suppresses the
doorbell for one request: the request is placed in the virtqueue, but the device is never told.
So the device never processes it and never posts a completion. Everything after that is the
regular driver code, unchanged. (Outside the test code, only the installer `tools/vcota2.c` gained
one line of output for this experiment: `TIMEOUT ... waited_us=`, how long a request waited.)

1. `submit_and_wait()` waits for the completion. After the timeout (`-t`, default 5000 ms) it
   logs `device timeout on queue 0 - device marked broken` and returns `ETIMEDOUT`. The device
   still owns the descriptor and might write into the buffer later, so the driver stops using it.
2. The client gets `ETIMEDOUT`.
3. `main()` leaves its dispatch loop, logs `exiting after device failure` and exits with status 1.
4. A replacement driver resets the device and passes its startup self-test.

This is a simulated missing completion in QEMU, not a physical hardware hang.

## Three cases

One fresh Arm QNX 8.0 guest with two virtio-crypto devices, a sealed 1 MiB update, device A
hanging at request 3 (chunk 3).

| Case | Strategy | What happens | Result |
|---|---|---|---|
| `recover` | single | the driver times out after 5.04 s and exits with status 1; a replacement starts; the installer reconnects 0.12 s later and repeats chunk 3 | installed, image = source, same installer PID; chunk 3 recovered and verified 5.16 s after it was sent, then the rest of the update completed |
| `takeover` | adaptive | the driver times out after 5.05 s; B computes the rest | installed, image = source |
| `no-restart` | single | the driver times out and exits; no replacement | **refused**, previous image unchanged |

The times come from the installer's `TIMEOUT ... waited_us=` line (from sending the request
to the driver's error reply) and its `RECOVER ... us=` line (from that reply to the verified
answer of the restarted driver). They describe this emulated VM. Most of the total is the
driver's configured 5 s timeout. A shorter `-t` detects a hang sooner but risks giving up on a
slow device.

## Check it

```sh
node tests/check-hang.cjs
```

The checker requires in each case the injected hang at request 3, the suppressed doorbell, the
driver's own timeout message, its exit with status 1, a wait of at least 5 s, and either the
replacement's self-test and status page, an unchanged installer PID, request counts that add up
(per device and on the replacement) and the source image, or the refusal with the previous image
kept. 17 altered copies of the log are rejected.

Re-running the experiment needs QNX SDP 8.0 and QEMU:
`node scripts/demo-pair.cjs --hang <arm-ifs> new.log`, with an image built as in
[RESILIENCE.md](RESILIENCE.md#reproduce-the-fault-experiment).

## Limits

- One recorded run. A real device can hang in other ways (an interrupt that never comes, a
  device that stops after posting part of a chain); only the missing completion is covered.
- The timeout is a fixed value. While one request waits, the driver serves no other request on
  that device: with one dispatch thread and one request in the device (the default), a hang
  delays every client of that device for up to the timeout. With `-q` the dispatch thread
  does not wait; other requests go on as long as the device answers them, until the timeout
  ends the device for all of them ([INFLIGHT.md](INFLIGHT.md)). Only the default was run here.
- After a hard crash the device could still write into memory (no SMMU confinement, roadmap).
