# Do you need two crypto devices? A controlled comparison

The [dual-device installer](RESILIENCE.md) asks both virtual devices to decrypt every chunk.
Every VCOTA2 package also carries an authenticated SHA-256 per 32 KiB chunk, so a wrong
answer is caught even with one device. A fair question is therefore: what does the second
device buy, and at what cost? This experiment answers it under identical conditions.

[Recorded run](../evidence/strategy-run.log) · [Guest script](../tests/strategy-guest.sh) ·
[Checker](../tests/check-strategy.cjs) · [Installer](../tools/vcota2.c)

## Three strategies, one installer

`VCOTA2_STRATEGY` selects how `vcota install2` obtains each chunk. Every strategy checks every
answer against the authenticated chunk digest and the whole staged file against the image
digest before it replaces the old image.

| Strategy | What it does |
|---|---|
| `single` | Only device A. If its driver dies, the installer reconnects after the restart and retries the chunk. A wrong answer has no second source, so the update is refused. |
| `standby` | A computes. B is asked only when A fails or A's answer does not match the chunk digest. The installer does not wait for A to restart; it reconnects to A when A is back. |
| `dual` (default) | A and B compute every chunk. A disagreement is settled against an independent software reference, the wrong device is isolated, and the right one must produce a fresh answer. |

## Eight fault cases, at different stages

One fresh Arm QNX 8.0 guest in QEMU with two virtio-crypto devices. The same sealed 1 MiB
update (33 chunks including the padding block) is installed 24 times: eight cases × three
strategies. Each case restarts both drivers. The faults come from a test-only linker wrapper
([`tests/admission-fault.c`](../tests/admission-fault.c)) that is not part of the regular driver.

| Case | Where the fault hits |
|---|---|
| `exit-before` | A's driver dies after receiving request 2, **before** the device sees it |
| `exit-after` | A's device completes request 2, the driver dies **before replying** |
| `error-status` | A's device completes request 2 but **reports an error status** |
| `wrong-a` | A's device returns request 2 with **one flipped bit** and a success status |
| `wrong-b` | the same on B |
| `wrong-both` | the same on both devices, identical wrong answers |
| `latent-spare` | B answers **every** request with one flipped bit (a latent fault), and A's driver dies before request 5 |

After an exit a regular driver starts on the same device, as a supervisor would do.

## Result

Cost is counted as device requests. That shows how much work each strategy gives the
devices; it is not a time measurement, and fewer requests do not mean a proportionally
shorter install. Run `node tests/check-strategy.cjs` to rebuild this table from the log.
The checker requires, for every one of the 24 installs, the expected outcome, the exact
injected fault and the exact reaction (takeover, recovery, isolation, repair or refusal),
that every installed image matches the source and that every refusal kept the previous image.
A copy of the log with all fault and reaction lines removed is rejected.

| Case | single | standby | dual |
|---|---|---|---|
| healthy | installed, 33 requests | installed, 33 | installed, 66 |
| exit-before | installed, 34 | installed, 34 | installed, 67 |
| exit-after | installed, 34 | installed, 34 | installed, 67 |
| error-status | installed, 34 | installed, 34 | installed, 67 |
| wrong-a | **refused**, previous image kept | installed, 34 | installed, 36 |
| wrong-b | installed, 33 (B never used) | installed, 33 (B never used) | installed, 36 (B isolated) |
| wrong-both | refused, previous image kept | refused, previous image kept | refused, previous image kept |
| latent-spare | installed, 34 (waits for A's restart) | **refused**, previous image kept | installed, 36 (B isolated in chunk 1) |
| **installed** | **6 of 8** | **6 of 8** | **7 of 8** |
| total requests | 206 | 212 | 379 |

No strategy installed a wrong image in any of the 24 installs: the authenticated chunk
digests catch every wrong answer. The strategies differ in **availability** and **work**:

- **Dual** completed the most cases, 7 of 8. Only `wrong-both` stopped it, as it stops all three.
- **Single** and **standby** completed 6 of 8 each, but fail in different cases. Single
  stops when its one device answers wrongly (`wrong-a`). Standby stops in `latent-spare`:
  it never asked B until A failed, then found B wrong too. Single completed that case by
  waiting for A's restart; the standby installer as built does not fall back to waiting for A
  once B has failed. A standby that does would probably complete it as well; that is not
  built or tested here.
- **Work.** When nothing goes wrong, standby needs half the device requests of dual (33 vs 66).
  Across the six cases that both completed, it needs 40.4 % fewer (202 vs 339). The total over
  all eight cases (212 vs 379, 44 % fewer) flatters standby, because it stops early in
  `latent-spare`. Request counts measure device work, not install time.
- **What dual buys** is early detection: in `wrong-b` and `latent-spare` it found the faulty B
  in its first answers while A was healthy. Standby never noticed B in `wrong-b`.

**Conclusion.** With authenticated chunk digests, a second device is not needed for
correctness; it is needed for availability. In these eight cases dual gave the highest
availability for about twice the device work of a single device. Standby saves work but, as
built, depends on the spare being good. The installer's default stays `dual`, which is
also what the [100-restart experiment](RESILIENCE.md) used.

## Limits

- One recorded run, emulated devices in one QEMU process. The faults are injected in software.
- Each case injects one fault pattern. Hangs (the driver's own timeout handles those, see
  [SAFETY.md](SAFETY.md) D3) and faults during session creation are not covered.
- In `dual`, if the remaining device also fails while repairing the same chunk, the update is
  refused rather than retried. Safe, but not tested here.
- Verified execution exists only in this installer. Ordinary qcrypto applications use the
  plugin's reconnect and retry, which cannot detect a wrong answer from the device.
