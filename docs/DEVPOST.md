# Devpost submission text

The text between the two lines goes into the Devpost form. A longer version with every detail
is in [DEVPOST-LONG.md](DEVPOST-LONG.md); the repository README covers the rest.

---

## Project name

devc-vcrypto: a virtio-crypto driver for QNX OS 8.0

## Tagline

One installer survived 100 forced driver exits and caught a one-bit error reported as success.

## About the project

For vehicle software teams, I built **devc-vcrypto**, a virtio-crypto driver that runs as a separate user-space resource manager on QNX OS 8.0. In an Arm guest on QEMU with two software-backed devices, I forced 100 driver exits during one 4 MiB test update. A script restarted the driver each time. The same installer caught an injected one-bit error reported as success, repaired the chunk and matched the source SHA-256.

**What if both devices agree on the wrong answer?** In a separate test, the installer [refused the update](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L20-L24) and kept the old image. Every chunk must match an authenticated digest. When I [made the repair fail too](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L41-L46), the installer again preserved the previous image.

**What if a device stops answering?** A test-only build hid one request from device A. The driver's own timeout in [driver/vcrypto_hw.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/vcrypto_hw.c#L190-L254) fired after 5 s, it exited with status 1, and a replacement passed its self-test. Within 5.16 s of sending the stalled request, the same installer had recovered and verified the interrupted chunk (5.04 s of that is the timeout). It then completed the 1 MiB update with a matching SHA-256. Without a replacement it refused and kept the old image ([hang log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/hang-run.log), [how it works](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/HANG.md)).

### How the installer survived

The driver registers with [resmgr_attach() in driver/main.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c#L898). Applications talk to it through QNX message passing. In the 4 MiB dual-device test, a lab build exited after decryption, just before [MsgReplyv()](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c#L527-L560). The installer stayed alive in its own process, reconnected and retried the interrupted chunk.

Then a [test hook flipped one bit](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L322) in device B’s answer for chunk 105. The installer used an independent software calculation and the authenticated digest to identify B as faulty. It isolated B and required a fresh, matching reply from A. [The decision in tools/vcota2.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tools/vcota2.c#L342-L365) shows exactly when it refuses a repair.

In [evidence/resilience-recheck.log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L218-L221), the [starting PID](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L116) is still visible at the end of the run.

```text
VERIFIED pid=1163276 chunks=129 dual=105 recoveries=100 repairs=1
INSTALLED2 readback=verified bytes=4194304
```

Compare the [source](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L5) and [installed image](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L337) SHA-256 values.

### What developers can use

I found no public virtio-crypto driver for QNX OS 8.0 (checked 10 Dec 2026). Vehicle software teams can connect existing qcrypto applications to a virtual crypto device through [qcrypto.conf](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/demo-run.log#L42-L54). The driver supports x86-64 PCI and Arm virtio-mmio. I tested AES-CBC in QEMU. The plugin ([plugin/qcrypto_vcrypto.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/plugin/qcrypto_vcrypto.c#L152-L159)) can reconnect and retry after a restart. Detecting silent errors requires the checked installer’s additional verification.

A background updater can share a driver with higher-priority callers. In a separate QNX test, the driver thread ran at priority 30 for a priority-30 caller and 7 for a priority-7 caller. I measured this [before](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/checked-pair.log#L118-L120) and [after](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/checked-pair.log#L165-L167) a [6 MiB installation and driver switch with 250 successful round trips](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/checked-pair.log#L122-L151). Deadline guarantees remain untested.

A separate demo uses two QNX guests as two ECUs that authenticate speed and brake messages on their own devices. While its crypto driver was offline, the receiver [dropped a genuine 105 km/h reading it could not verify](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/ecu-run.log#L37-L66) instead of trusting it.

### When is a second device worth using?

I used a **separate 1 MiB package** for [36 installations across four policies and nine scenarios](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/STRATEGY.md). Adaptive standby completed eight scenarios and dual completed seven. In the healthy case, adaptive issued 33 device requests and dual issued 66. Dual exposed a faulty spare earlier. I designed adaptive after seeing earlier results, so these counts describe the cases I tested.

### Verification and limits

Both virtual devices used software cryptography in one QEMU process. I used random test data and injected faults with lab builds. Physical hardware and power-loss durability remain untested.

From the repository root, Node.js 20 or later can check the recorded results.

```sh
node tests/check-resilience.cjs evidence/resilience-recheck.log
node tests/check-strategy.cjs
```

[Reproducing the Arm experiment](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/RESILIENCE.md#reproduce-the-fault-experiment) requires QNX SDP 8.0 and QEMU.

Claude and Codex assisted with development, review, test automation, documentation and demo preparation. The optional offline viewer includes an AI-generated instrument illustration. The [optional vcguard model](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/AI.md) can tighten client limits. The installer makes its verification decisions using authenticated digests and software checks.

## Built with

C, QNX SDP 8.0, QNX OS 8.0, qcrypto, libpci, resource manager framework, SLM, mkqnximage, QEMU, virtio-crypto, OpenSSL, Node.js.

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
