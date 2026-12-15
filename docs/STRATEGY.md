# Do you need two crypto devices? A controlled comparison

The [dual-device installer](RESILIENCE.md) asks both virtual devices to decrypt every chunk.
Every VCOTA2 package also carries an authenticated SHA-256 per 32 KiB chunk, so a wrong
answer is caught even with one device. A fair question is therefore: what does the second
device buy, and at what cost? This experiment answers it under identical conditions.

[Recorded run](../evidence/strategy-run.log) · [Guest script](../tests/strategy-guest.sh) ·
[Checker](../tests/check-strategy.cjs) · [Installer](../tools/vcota2.c)

## Four strategies, one installer

`VCOTA2_STRATEGY` selects how `vcota install2` obtains each chunk. Every strategy checks every
answer against the authenticated chunk digest and the whole staged file against the image
digest before it replaces the old image.

| Strategy | What it does |
|---|---|
| `single` | Only device A. If its driver dies, the installer reconnects after the restart and retries the chunk. A wrong answer has no second source, so the update is refused. |
| `standby` | A computes. B is asked only when A fails or A's answer does not match the chunk digest. If B then fails too, the update is refused. |
| `adaptive` | Like standby, but if B also fails or answers wrongly, B is isolated and A gets one bounded recovery (wait up to 3 s for its restart); the chunk still has to match the digest. |
| `dual` (default) | A and B compute every chunk. A disagreement is settled against an independent software reference, the wrong device is isolated, and the right one must produce a fresh answer. Both devices must be present. |

## Nine scenarios: a healthy baseline and eight faults at different stages

One fresh Arm QNX 8.0 guest in QEMU with two virtio-crypto devices. The same sealed 1 MiB
update (33 chunks including the padding block) is installed 36 times: nine cases × four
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
| `latent-spare` | B answers **every** request with one flipped bit (a latent fault), and A's driver dies at chunk 5 (in `dual` that is A's request 6, because dual spends one extra request repairing chunk 1) |
| `a-gone` | A's driver dies before request 2 and is **not restarted** |

After an exit a regular driver starts on the same device, as a supervisor would do, except in `a-gone`.

## Result

Cost is counted as device requests. That shows how much work each strategy gives the
devices; it is not a time measurement. Run `node tests/check-strategy.cjs` to rebuild this
table from the log. For every one of the 36 installs the checker requires the expected
outcome, the exact injected fault and reaction (takeover, recovery, isolation, repair or
refusal), all 33 chunks verified, the expected request counts, byte counts that fit the
requests, that every installed image matches the source and that every refusal kept the
previous image. 18 altered copies of the log are rejected, among them one with all fault
lines removed, one claiming zero verified chunks and one claiming 528 bytes for 1 MiB.

| Case | single | standby | adaptive | dual |
|---|---|---|---|---|
| healthy | installed, 33 requests | installed, 33 | installed, 33 | installed, 66 |
| exit-before | installed, 34 | installed, 34 | installed, 34 | installed, 67 |
| exit-after | installed, 34 | installed, 34 | installed, 34 | installed, 67 |
| error-status | installed, 34 | installed, 34 | installed, 34 | installed, 67 |
| wrong-a | **refused** | installed, 34 | installed, 34 | installed, 36 |
| wrong-b | installed, 33 (B unused) | installed, 33 (B unused) | installed, 33 (B unused) | installed, 36 (B isolated) |
| wrong-both | refused | refused | refused | refused |
| latent-spare | installed, 34 | **refused** | installed, 35 | installed, 36 |
| a-gone | **refused** | installed, 34 | installed, 34 | **refused** |
| **installed** | **6 of 9** | **7 of 9** | **8 of 9** | **7 of 9** |
| total requests | 208 | 246 | 275 | 383 |

"Refused" always means: nothing published, the previous image kept. No strategy installed a
wrong image in any of the 36 installs: the authenticated chunk digests catch every wrong answer.

- **Adaptive** completed the most cases, 8 of 9, with the same 33 requests as a single device
  when nothing goes wrong. Across the seven cases that both adaptive and dual completed it
  needed 36.8 % fewer requests (237 vs 375). Request counts measure device work, not time.
- **Dual** stops in `a-gone` because it insists on both devices; a dual installer that falls
  back to one device would probably complete it. It is the only strategy that **notices** a
  faulty spare while the main device is healthy (`wrong-b`): adaptive and standby never ask B
  there, so the fault stays hidden until it matters.
- **Standby** fails in `latent-spare` because it does not go back to A once B has failed.
  Adaptive is exactly that fix.
- **Single** stops on any wrong answer and on a device that does not come back.

**Conclusion.** With authenticated chunk digests, a second device is not needed for
correctness; it is needed for availability. In this matrix `adaptive` gives the highest
availability at single-device cost in normal operation; `dual` costs about twice the work and
buys early detection of a faulty spare. Honest caveat: adaptive and the `a-gone` case were
designed together, after the first results were known, so this is not a blind comparison.
The installer's default stays `dual`, which the [100-restart experiment](RESILIENCE.md) used.

## Limits

- One recorded run, emulated devices in one QEMU process. The faults are injected in software.
- Dual's two requests per chunk are issued one after the other, so a slow A also delays B;
  parallel dispatch is not built.
- Each case injects one fault pattern. A device that stops responding is tested separately in
  [HANG.md](HANG.md); faults during session creation are not covered.
- In `dual`, if the remaining device also fails while repairing the same chunk, the update is
  refused rather than retried. Safe, but not tested here.
- The three two-device strategies need both devices to pass the start-up check. If one is
  missing when the update starts, they refuse (`REFUSE need two distinct startup-checked
  devices` in [`tools/vcota2.c`](../tools/vcota2.c)) and the old image stays; they do not fall
  back to one device. `single` works on A alone. Starting on one checked device and adding the
  second later is not built.
- Verified execution exists only in this installer. Ordinary qcrypto applications use the
  plugin's reconnect and retry, which cannot detect a wrong answer from the device.
