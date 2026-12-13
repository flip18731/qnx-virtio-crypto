# Devpost submission text

The text between the two lines goes into the Devpost form. A longer version with every detail
is in [DEVPOST-LONG.md](DEVPOST-LONG.md); the repository README covers the rest.

---

## Tagline (one line)

One QNX installer survived 100 crypto driver exits and caught a wrong answer that came back marked successful.

## About the project

### What happens when a crypto driver disappears mid-update?

Cars now run several operating systems as virtual machines on one chip. The guests need crypto
for signed updates and secure messages, and the standard way to give a VM a crypto device is
virtio-crypto. I found no public driver for it on QNX OS 8.0, so I built one: `devc-vcrypto`,
for x86-64 (PCI) and Arm (virtio-mmio).

On QNX the driver is an ordinary user-space process, a resource manager reached only through
message passing. When it dies, the applications using it do not. That let me stop the driver
after it had decrypted a chunk, just before it replied to the installer. The installer stayed
alive.

In a QNX Arm guest in QEMU I repeated that failure **100 times during one 4 MiB test update**.
Each time a lab script started a new driver process; the installer reconnected and retried only
the interrupted chunk. Its process ID stayed **1163276** for the whole run.

Then the second device appeared to succeed. A test hook flipped one bit in its answer for chunk
105 and left the success status intact. The two devices disagreed. The installer checked an
independent software calculation against the authenticated chunk digest, isolated B for the
rest of the install and asked A to compute the chunk again. It read the staged file back before
replacing the old image. [The installed SHA-256](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L337) matched [the source](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L5).

**And when recovery cannot be trusted, it stops.** When both devices returned the same wrong
answer, the installer [refused the update](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L20-L25). When the repair itself came back wrong,
it [stopped as well](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L41-L46). Both times the previous image kept [its original digest](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L4).

### Two layers

The driver and its qcrypto plugin serve unchanged qcrypto applications that use AES-CBC or
AES-ECB and are routed to the device in `qcrypto.conf`; after a driver restart they reconnect and
retry, but cannot tell a wrong answer from the device. The checks above belong to the update
installer, which opens two driver paths through native QNX IPC and verifies every chunk against
an authenticated digest.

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

1. [100 recoveries, one repair and the final readback](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L115-L221) · [the injected bit flip](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L322)
2. [Failed repair: previous image kept](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L41-L46)
3. [All 36 strategy outcomes](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/STRATEGY.md)
4. [How the driver uses QNX: resource manager, interrupt thread, priority inheritance](https://github.com/flip18731/qnx-virtio-crypto#why-qnx-makes-this-possible)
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
- Gallery order: the stress result, the failed-repair refusal, the strategy table, then the two
  105 km/h records.
- Timing: only measurements of this driver (`evidence/bench-run.log`), never of QNX itself
  and no comparison with QNX's software crypto (licence s. 4.6(i); the organisers' forum answer:
  https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0).
