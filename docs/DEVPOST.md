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

**What if a device stops answering?** A test-only build hid one request from device A. The driver's own timeout in [driver/vcrypto_hw.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/vcrypto_hw.c#L251-L306) fired after 5 s, it exited with status 1, and a replacement passed its self-test. Within 5.16 s of sending the stalled request, the same installer had recovered and verified the interrupted chunk (5.04 s of that is the timeout). It then completed the 1 MiB update with a matching SHA-256. Without a replacement it refused and kept the old image ([hang log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/hang-run.log), [how it works](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/HANG.md)).

### How the installer survived

The driver registers with [resmgr_attach() in driver/main.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c#L1054). Applications talk to it through QNX message passing. In the 4 MiB dual-device test, a lab build exited after decryption, just before [MsgReplyv()](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c#L597-L656). The installer stayed alive in its own process, reconnected and retried the interrupted chunk.

Then a [test hook flipped one bit](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L322) in device B’s answer for chunk 105. The installer used an independent software calculation and the authenticated digest to identify B as faulty. It isolated B and required a fresh, matching reply from A. [The decision in tools/vcota2.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tools/vcota2.c#L342-L365) shows exactly when it refuses a repair.

In [evidence/resilience-recheck.log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L218-L221), the [starting PID](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L116) is still visible at the end of the run.

```text
VERIFIED pid=1163276 chunks=129 dual=105 recoveries=100 repairs=1
INSTALLED2 readback=verified bytes=4194304
```

Compare the [source](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L5) and [installed image](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log#L337) SHA-256 values.

### Watch the driver run

`scripts/live.sh` runs the driver in one terminal for two minutes. The top is `vctop`, a live view I wrote for it; the bottom shows each command as it runs. In the [recorded session](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/live-run.cast) the driver runs as uid 100 with one ability left, serves a priority-50 caller at priority 50, and is killed twice under load: the live view saw it back after 635 ms and 457 ms, and both clients finished with 0 failed operations. A guard limits four hoarding processes; when the guard is killed, the driver applies its own fail-safe quota. `node tests/check-live.cjs` replays the recording and checks all of this ([what each line means](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/LIVE.md)).

### What developers can use

The QNX SDP 8.0 has no virtio-crypto driver (checked 10 Dec 2026). Vehicle software teams can connect existing qcrypto applications to a virtual crypto device through [qcrypto.conf](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/demo-run.log#L42-L54). The driver supports x86-64 PCI and Arm virtio-mmio. I tested AES-CBC in QEMU. The plugin ([plugin/qcrypto_vcrypto.c](https://github.com/flip18731/qnx-virtio-crypto/blob/main/plugin/qcrypto_vcrypto.c#L152-L159)) can reconnect and retry after a restart. Detecting silent errors requires the checked installer’s additional verification.

There are three ways in, and one process owns the device: the driver's own `devctl` API, qcrypto, and QNX's `/dev/crypto`. For the third I wrote a backend plugin for QNX's `devcrypto` service, so stock `openssl enc -engine devcrypto` encrypted 3 MiB on the device with output identical to software ([log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/devcrypto-run.log), [how it works](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/DEVCRYPTO.md)). On PCI the driver uses MSI-X with two vectors and returns to the interrupt line when a vector is refused: [36 checks in nine cases](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/MSIX.md), four of them with injected faults.

By default the driver keeps one request in the device, which gives an urgent caller the shortest wait. With [`-q 4`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/INFLIGHT.md) it keeps up to four: callers wait in QNX message passing while the device works, completions are collected at the waiting caller's priority, and the last slot is kept for a more urgent caller. Four callers got 33 % more requests per second at 64 KiB and 51 % more at 4 KiB, with every result checked against OpenSSL, also while callers were killed mid-request ([log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/inflight-run.log)).

A background updater can share a driver with higher-priority callers. In a separate QNX test, the driver thread ran at priority 30 for a priority-30 caller and 7 for a priority-7 caller. I measured this [before](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/checked-pair.log#L118-L120) and [after](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/checked-pair.log#L165-L167) a [6 MiB installation and driver switch with 250 successful round trips](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/checked-pair.log#L122-L151). Deadline guarantees remain untested.

A separate demo uses two QNX guests as two ECUs that authenticate speed and brake messages on their own devices. While its crypto driver was offline, the receiver [dropped a genuine 105 km/h reading it could not verify](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/ecu-run.log#L37-L66) instead of trusting it. A [measurement series](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/SECOC.md) on the same two ECUs adds 27,000 frames at six send rates and 2,500 attack frames that flip each of the 192 bits of a frame. It also adds eight driver crashes, a 5 s outage, and load next to a receiver at two priorities. Every count is scored against the sender's and the attacker's own records: 0 wrong verdicts.

### When is a second device worth using?

I used a **separate 1 MiB package** for [36 installations across four policies and nine scenarios](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/STRATEGY.md). Adaptive standby completed eight scenarios and dual completed seven. In the healthy case, adaptive issued 33 device requests and dual issued 66. Dual exposed a faulty spare earlier. I designed adaptive after seeing earlier results, so these counts describe the cases I tested.

### Verification and limits

Both virtual devices used software cryptography in one QEMU process. I used random test data and injected faults with lab builds. Physical hardware and power-loss durability remain untested.

From the repository root, Node.js 20 or later can check the recorded results.

```sh
node tests/check-resilience.cjs evidence/resilience-recheck.log
node tests/check-strategy.cjs
node tests/check-live.cjs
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
- Video: the live cut, `video/out/vcrypto-live.mp4` (2:38, 1920x1080, no sound; built by
  `node video/live.js render`, see video/LIVE.md, which also has a text for an optional voice).
  It opens as the text does: 100 driver exits, one wrong answer, the two equal SHA-256 lines,
  shown as unedited lines of the guest log. Then one recorded terminal session at its own
  speed: an ordinary process, three ways in, priority inheritance, two driver crashes, the
  guard, the totals. Its last card says what was tested and what was not. It shows request
  rates and restart gaps of this driver only (the entrant's own software), nothing about QNX.
  The earlier films predate MSI-X, `/dev/crypto` and the live view, and the 2:57 film still
  says "no public driver" on its context card.
- Gallery: upload `docs/img/gallery-1-stress.png` first, `docs/img/gallery-3-live.png` second
  (one unedited frame of the recorded session, built by `node video/gallery.js`) and
  `docs/img/gallery-2-refusal.png` third (all 1500x1000; 1 and 2 are built only from unedited
  lines of evidence/resilience-recheck.log). Then the strategy table and the 105 km/h records
  (`docs/img/scene10.svg` as a screenshot).
- Project name field: "devc-vcrypto: a virtio-crypto driver for QNX OS 8.0".
- Timing: only measurements of this driver (`evidence/bench-run.log`), never of QNX itself
  and no comparison with QNX's software crypto (licence s. 4.6(i); the organisers' forum answer:
  https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0).
