# Devpost submission text

The text between the two lines goes into the Devpost form. A longer version with every detail
is in [DEVPOST-LONG.md](DEVPOST-LONG.md); the repository README covers the rest.

---

## Project name

devc-vcrypto: a virtio-crypto driver for QNX OS 8.0

## Tagline (one line)

One installer survived 100 forced driver exits and caught a one-bit error reported as success.

## About the project

### What happens when a crypto driver disappears mid-update?

I built a virtio-crypto driver, `devc-vcrypto`, as a QNX OS 8.0 user-space resource manager. In an
Arm guest on QEMU, I forced the driver to exit 100 times after decryption but before it could
reply. A lab script restarted it each time, and the same installer process reconnected and
retried only the interrupted chunk. When a test hook flipped one bit in device B's answer and
left the success status intact, the installer isolated B and had A compute the chunk again. The
4 MiB test image matched the source SHA-256.

The evidence, line by line: the installer started as [`CLIENT pid=1163276`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L116); after the
run it reported [`VERIFIED pid=1163276 ... recoveries=100 repairs=1`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L218-L221) with B
isolated and chunk 105 repaired on A, then read the staged file back. [The installed SHA-256](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L337)
equals [the source](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L5).

Why this matters: cars now run several operating systems as virtual machines on one chip. The
guests need crypto for signed updates and secure messages, and the standard way to give a VM a
crypto device is virtio-crypto. I found no public driver for it on QNX OS 8.0. The driver supports
x86-64 (PCI) and Arm (virtio-mmio). Because on QNX it is an ordinary process reached only through
message passing, its death costs a restart, not the applications that use it.

**And when recovery cannot be trusted, it stops.** When both devices returned the same wrong
answer, the installer [refused the update](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L20-L25). When the repair itself came back wrong,
it [stopped as well](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L41-L46). Both times the previous image kept [its original digest](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L4).

### Two layers

The driver and its qcrypto plugin serve unchanged qcrypto applications that use AES-CBC or
AES-ECB and are routed to the device in `qcrypto.conf`; after a driver restart they reconnect and
retry, but cannot tell a wrong answer from the device. The checks above belong to the update
installer, which opens two driver paths through native QNX IPC and verifies every chunk against
an authenticated digest.

### An urgent request and a background update on one driver

On a shared vehicle computer, an urgent request and a background update can reach the same
driver. Through QNX message passing the driver thread takes the caller's priority: in a separate
test it ran at [priority 30 for a priority-30 caller and 7 for a priority-7 caller](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/checked-pair.log#L119-L120)
(also on x86, [scene 5](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/demo-run.log#L92-L93)). This shows the inheritance, not a
deadline guarantee: a request the device is already processing still has to finish first.

### Is a second device worth using?

I tested four policies against the same package in nine scenarios, a healthy baseline and eight
faults. No policy installed a wrong image. Adaptive standby completed eight, asking both devices
every time completed seven but exposed a faulty spare earlier. In the healthy run adaptive issued
33 cipher requests and dual 66; these count requests, not elapsed time. I designed adaptive after
seeing the earlier results.

A second use case: two QNX guests act as two ECUs and authenticate speed and brake messages on
their own devices. While both drivers were killed, the receiver [dropped a genuine 105 km/h
reading it could not verify](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/ecu-run.log#L37-L66) instead of trusting it, and rejected
all five test attacks.

### Check the evidence

1. [Recovery count, repair and readback](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L218-L221) · [the injected bit flip](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L322) · [all 100 recoveries](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L115-L221)
2. [Failed repair: previous image kept](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L41-L46)
3. [All 36 strategy outcomes](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/STRATEGY.md)
4. Where QNX is in the code: [`resmgr_attach`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c#L898), [the cipher reply with `MsgReplyv`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c#L527-L560), [the interrupt thread](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/vcrypto_hw.c#L113), [`procmgr_ability`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c#L728-L735), [the startup self-test](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/startup_test.c#L59), [the plugin's reconnect](https://github.com/flip18731/qnx-virtio-crypto/blob/main/plugin/qcrypto_vcrypto.c#L93), [the installer's recovery](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tools/vcota2.c#L153), [isolation and repair](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tools/vcota2.c#L304), [readback](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tools/vcota2.c#L382)
5. [Two ECUs](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/ecu-run.log), [1,000,000 fuzzed messages](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/fuzz-run.log), [the optional learned guard](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/AI.md), [a step-by-step codelab](https://github.com/flip18731/qnx-virtio-crypto/blob/main/codelab/qnx-virtio-crypto-driver/qnx-virtio-crypto-driver.md)

Run the first three checks from the repository root with Node.js 20 or later:

```sh
node tests/check-resilience.cjs evidence/resilience-recheck.log
node tests/check-strategy.cjs
```

These commands check recorded output. [Reproducing the guest experiment](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/RESILIENCE.md)
needs QNX SDP 8.0 and QEMU. Both virtual devices use software cryptography in the same QEMU
process, not a hardware accelerator. The image was random test data. Separate lab binaries
injected the failures. Physical hardware and power-loss durability remain untested.

Claude and Codex assisted with development, review, test automation, documentation and demo
preparation. The optional offline viewer includes an AI-generated instrument illustration.

## Built with

C, QNX SDP 8.0, QNX OS 8.0, qcrypto, libpci, resource manager framework, SLM, mkqnximage,
QEMU, virtio-crypto, OpenSSL (software reference and test oracle), Node.js.

---

## Notes for the submission form (not part of the text)

- Category: **Low-level Software**.
- Bonus prizes: the project can win one bonus prize. For Best Codelab the organisers ask for a
  pull request to github.com/qnx/codelabs (forum answer:
  https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0).
  Enter the URL of that pull request in the Best Codelab/Tutorial field. The same file is in this
  repository: codelab/qnx-virtio-crypto-driver/qnx-virtio-crypto-driver.md. Best use of
  QNX-specific Technologies needs no extra field.
- Video: re-cut the opening to match the text: the 100 driver exits with the unchanged installer
  PID, block 105 wrong with a success status, isolated and repaired, the two equal SHA-256 lines.
  Say early that on QNX the driver is its own process, so the installer survives. Label the
  injected faults, the QEMU software devices and the random 4 MiB image. The ECU story follows
  as the second use case.
- Gallery: upload `docs/img/gallery-1-stress.png` first and `docs/img/gallery-2-refusal.png`
  second (both 1500x1000, built only from unedited lines of evidence/resilience-recheck.log). Then
  the strategy table and the 105 km/h records (`docs/img/scene10.svg` as a screenshot).
- Project name field: "devc-vcrypto: a virtio-crypto driver for QNX OS 8.0".
- Timing: only measurements of this driver (`evidence/bench-run.log`), never of QNX itself
  and no comparison with QNX's software crypto (licence s. 4.6(i); the organisers' forum answer:
  https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0).
