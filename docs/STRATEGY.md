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

## Seven fault cases, each at a different stage

One fresh Arm QNX 8.0 guest in QEMU with two virtio-crypto devices. The same sealed 1 MiB
update (33 chunks including the padding block) is installed 21 times: seven cases × three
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

After an exit a regular driver starts on the same device, as a supervisor would do.

## Result

Cost is counted as device requests, not time. Run `node tests/check-strategy.cjs` to rebuild
this table from the log; it also checks that every installed image matches the source and
that every refusal kept the previous image.

| Case | single | standby | dual |
|---|---|---|---|
| healthy | installed, 33 requests | installed, 33 requests | installed, 66 requests |
| exit-before | installed, 34 | installed, 34 | installed, 67 |
| exit-after | installed, 34 | installed, 34 | installed, 67 |
| error-status | installed, 34 | installed, 34 | installed, 67 |
| wrong-a | **refused**, previous image kept | installed, 34 | installed, 36 |
| wrong-b | installed, 33 (B never used) | installed, 33 (B never used) | installed, 36 (B isolated) |
| wrong-both | refused, previous image kept | refused, previous image kept | refused, previous image kept |

No strategy ever installed a wrong image: the authenticated digests make all three safe.
The strategies differ in **availability** and **cost**:

- **One device** is enough to stay correct, but a device that answers wrongly stops the update.
- **Standby** completed every case that dual completed, with about **half the device work**.
- **Dual** costs twice the work. What it buys is **early detection**: in `wrong-b` it found
  and isolated the faulty B while A was healthy. With standby the same faulty B stays
  unnoticed until A fails, and then both are unusable at once.

**Conclusion.** For an update installer with authenticated chunk digests, `standby` is the
better default trade-off; `dual` is worth its cost only where a latent fault in the spare
device must be found before it is needed. The default stays `dual` only because the
[100-restart experiment](RESILIENCE.md) was recorded with it.

## Limits

- One recorded run, emulated devices in one QEMU process. The faults are injected in software.
- Each fault hits one request of one instance. It does not cover hangs (the driver's own
  timeout handles those, see [SAFETY.md](SAFETY.md) D3), a device that stays wrong after a
  restart on every request, or faults during session creation.
- Verified execution exists only in this installer. Ordinary qcrypto applications use the
  plugin's reconnect and retry, which cannot detect a wrong answer from the device.
