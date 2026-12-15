<p align="center"><img src="branding/logo-light-1200.png" alt="vcrypto" width="420"></p>

# devc-vcrypto: a virtio-crypto driver for QNX OS 8.0 virtual machines

**QNX Global Hackathon 2026 · Category: Low-level Software · Licence: Apache-2.0**

**I made the crypto driver exit 100 times during one update. Then I made a second crypto
device return a wrong result while reporting success. The installed image still matched the
source, byte for byte.**

<p align="center"><img src="docs/img/gallery-1-stress.png" alt="Selected unedited lines from the guest log: installer pid 1163276, 100 RECOVER lines, ISOLATE lane=B chunk=105, REPAIR lane=A chunk=105, VERIFIED recoveries=100 repairs=1, readback verified, and equal SHA-256 for source and installed image" width="760"></p>

In one QNX 8.0 Arm guest with two virtio-crypto devices, one installer process (the same PID from
start to end) decrypted a 4 MiB update. The driver for device A exited 100 times; each time a new
driver started, and the installer reconnected and repeated only the interrupted block. Device B
then returned block 105 with one flipped bit and a success status. The installer compared it with
the authenticated checksum for that block, isolated B, had A compute the block again, read the
staged file back and only then replaced the old image. Final SHA-256 = source SHA-256. When both devices returned the same wrong answer, or the repair
itself came back wrong, the installer [refused](evidence/resilience-recheck.log#L20-L46) and the old image kept its digest.
[Guest log](evidence/resilience-recheck.log#L337) · [How it works](docs/RESILIENCE.md) ·
check the log offline: `node tests/check-resilience.cjs evidence/resilience-recheck.log`

**What is real and what is injected.** QNX OS 8.0 runs in QEMU. The two crypto devices are QEMU's
virtio-crypto devices, backed by software crypto in QEMU, not a hardware accelerator. The 100 exits
and the flipped bit come from a test-only build of the driver; the update is random test data.

**Two layers.** The driver is the product; the checked installer shows what can be built on it.

| Layer | Who uses it | What happens when the driver or device fails |
|---|---|---|
| `devc-vcrypto` + qcrypto plugin | Unchanged qcrypto applications that use AES-CBC or AES-ECB and are routed to the device by one line in `qcrypto.conf` | The application reconnects after a driver restart and retries. It cannot tell a wrong answer from the device. |
| Checked installer (`vcota install2`) | Update installation, built on the driver | Every block is checked against an authenticated checksum, a second device steps in, and nothing is published until the whole file is verified. |

**Is a second device worth it?** I compared four strategies in nine scenarios (eight faults and a healthy baseline). With the
checksums no strategy installed a wrong image; the second device buys availability. An adaptive
standby completed 8 of 9 cases with single-device work in normal operation ([docs/STRATEGY.md](docs/STRATEGY.md)).

**Check it in 9 minutes**

| | What | Where | Time |
|---|---|---|---|
| 1 | The experiment above: 100 driver exits and one wrong answer in one update, same SHA-256. When both devices are wrong in the same way, or the repair is wrong too, the installer refuses and the old image keeps its digest | [docs/RESILIENCE.md](docs/RESILIENCE.md); `node tests/check-resilience.cjs evidence/resilience-recheck.log` | 1 min |
| 2 | A device that stops responding: the driver's own 5 s timeout fires, it exits, a replacement starts and the same installer finishes; without a replacement the update is refused | [docs/HANG.md](docs/HANG.md); `node tests/check-hang.cjs` | 1 min |
| 3 | Do you need two devices? Four strategies in nine scenarios (eight faults, one healthy baseline): no wrong image installed by any; adaptive completed 8 of 9 cases with single-device work when healthy, dual 7 of 9 at twice the work | [docs/STRATEGY.md](docs/STRATEGY.md); `node tests/check-strategy.cjs` | 1 min |
| 4 | A device that is wrong from the start: a startup self-test refuses it before it registers | [docs/ADMISSION.md](docs/ADMISSION.md); `node tests/check-admission.cjs` | 1 min |
| 5 | Two ECUs: attacks rejected while both drivers crash, scored against the sender's own record. A measurement series of 27,000 frames and 2,500 attack frames: 0 wrong verdicts | [`evidence/ecu-run.log`](evidence/ecu-run.log), [below](#also-two-ecus-on-one-bus); [docs/SECOC.md](docs/SECOC.md), `node tests/check-secoc.cjs` | 1 min |
| 6 | An unchanged qcrypto application installs an update while the driver is killed twice: same SHA-256, a tampered copy rejected | [`evidence/demo-run.log`](evidence/demo-run.log), scene 7 | 1 min |
| 7 | Two virtual devices behind one `/dev/vcrypto`: the supervisor switches A → B → A during a 6 MiB update, the byte counters add up to the ciphertext | [docs/PAIR.md](docs/PAIR.md); `node tests/check-pair.cjs` | 1 min |
| 8 | 1,000,000 hostile messages: 0 crashes, 0 hangs, 0 leaked device sessions | [`evidence/fuzz-run.log`](evidence/fuzz-run.log) | 30 s |
| 9 | The code behind it: interrupt thread, reconnect after a restart, the block check | [Code tour](#code-tour) | 1 min |
| 10 | What is not tested | [Limitations](#limitations) | 30 s |

The `node tests/check-*.cjs` scripts need only Node.js 20+, no QNX SDK. They check that the saved
logs are complete and consistent; re-running the experiments needs QNX and QEMU.

### See it run: one terminal, two minutes

<p align="center"><img src="docs/img/live.svg" alt="A recorded terminal session on QNX OS 8.0, replayed at its own speed in about two minutes. At the top the live view vctop: the device READY, MSI-X with 2 vectors, each client with its priority and quota, a red DRIVER DOWN while the driver is killed twice, four processes marked LIMITED by the guard. Below it the commands of the scenario as they run" width="820"></p>
<p align="center"><sub>The recorded session <a href="evidence/live-run.cast">evidence/live-run.cast</a>, replayed at its own speed
(one frame a second, about two minutes, then it starts again). The picture is generated from the recording.</sub></p>

`scripts/live.sh` runs the driver in front of you. The top of the terminal is `vctop`, a live
view that reads the driver four times a second; the bottom shows each command as it runs. Six
acts in about two minutes:

1. the driver is an unprivileged process with one ability left;
2. three ways in: the driver's own API, qcrypto, and `/dev/crypto` with stock OpenSSL;
3. priority inheritance, as a column: sent at 50, served at 50;
4. two driver crashes under load, 0 failed operations, each gap measured (635 and 457 ms in the
   recorded run; 0.4 to 1.3 s in four reruns, depending on how busy the host was);
5. the guard limits four hoarding processes, then is killed itself and the driver's fail-safe takes over;
6. the totals: 0 errors, 0 completions found by the watchdog.

[What each line means](docs/LIVE.md) · [the recorded session](evidence/live-run.cast) ·
[its log](evidence/live-run.log) · check both offline: `node tests/check-live.cjs`

### Also: two ECUs on one bus

**Two genuine messages said 105 km/h. Why did the receiver drop one?** At counter 32 the
receiver verified the speed. At counter 84 its crypto driver was offline, so it discarded a
reading it could not verify instead of trusting it. Both lines are in
[the receiver log](evidence/ecu-run.log#L37-L66). To step through the story, save
[the offline replay](docs/replay.html) and open it in a browser (the instrument is an
AI-generated illustration; every value on it comes from the QNX logs).

<p align="center"><img src="docs/img/scene10.svg" alt="Scene 10 terminal output: forged, modified and replayed frames are rejected while the drivers crash; 299 of 300 genuine frames accepted, 1 dropped while the device was down, 0 wrong verdicts" width="760"></p>
<p align="center"><sub>Scene 10: two QNX 8.0 guests in QEMU act as two ECUs. Each frame is authenticated with
AES-CMAC on each guest's own virtio-crypto device. Real output (excerpt, lines unchanged) from
<a href="evidence/ecu-run.log">evidence/ecu-run.log</a>.</sub></p>

**The problem.** Cars now run several operating systems as virtual machines on one chip. The
crypto engine belongs to the host, but the guests need it too: for signed and encrypted
updates, for secure messages, for TLS. The standard way to pass a crypto engine into a VM is the
virtio-crypto device, and the QNX SDP 8.0 has no driver for it (checked 10 Dec 2026). A crypto
driver is also a risk: if
it crashes inside a monolithic kernel, the whole system goes down.

**The result.**
- `devc-vcrypto`, a QNX 8.0 driver for virtio-crypto, on **x86_64 (PCI)** and **AArch64 (virtio-mmio)**.
- **Unchanged applications** use it: a plugin connects it to QNX's own crypto library
  (qcrypto), and one line in `qcrypto.conf` moves a program onto the device. (An application
  that asks qcrypto for no tag is matched by its program name.)
- **Three ways in, one owner of the device.** The driver's own `devctl` API, qcrypto, and QNX's
  `/dev/crypto` (cryptodev) through a `devcrypto` backend plugin, so stock
  `openssl enc -engine devcrypto` runs on the device too ([docs/DEVCRYPTO.md](docs/DEVCRYPTO.md)).
- **You can watch it.** `vctop` shows the device, the interrupts, every client with its priority
  and quota, restarts and the guard's decisions, live ([docs/LIVE.md](docs/LIVE.md)).
- **The driver can crash during a request.** QNX restarts it as an ordinary process, it cleans
  up the device, and the application keeps running with correct output. Scene 7 of the demo
  installs an encrypted, authenticated update while the driver is killed twice; the installed
  image is bit-exact.
- **A visible use case: two ECUs, one bus.** Two QNX guests, each with its own virtio-crypto
  device, exchange SecOC-style speed and brake frames. Every frame carries an AES-CMAC that each
  ECU computes on its own device (composed from the device's AES-CBC). An attacker on the bus
  without the key forges, flips bits and replays: all rejected. The drivers on both ECUs are
  killed while frames flow, and the receiver's driver is kept down for 5 s: 299/300 genuine
  frames accepted, 1 dropped while the device was gone (never accepted unchecked), 0 wrong
  verdicts (scene 10). A measurement series repeats this at scale: 27,000 genuine frames at six
  send rates, 2,500 attack frames that flip each of the 192 bits of a frame, eight driver
  crashes and a 5 s outage, 0 wrong verdicts ([docs/SECOC.md](docs/SECOC.md)).
- **Clients are untrusted**: 86 hostile-client checks and 1,000,000 fuzzed messages, with no crash.

**How.** A user-space resource manager (`/dev/vcrypto`) built from the QNX SDP 8.0 driver
building blocks: libpci, DMA memory, split virtqueues, interrupt threads (MSI-X, or the
interrupt line as the fallback), QNX message passing.

**Tested, and not tested.** Everything here runs on QNX OS 8.0 in QEMU 11.1.0 (x86_64 and AArch64).
It is a working building block, not a production automotive service:
- tested against QEMU's virtio-crypto device (builtin backend), not on physical hardware and
  not under a hypervisor such as the QNX Hypervisor;
- AES-CBC only, because that is what the QEMU backend offers; no AES-GCM or other AEAD yet;
- no SMMU confinement of device DMA after a hard driver crash (see [docs/SAFETY.md](docs/SAFETY.md), D7);
- one data request in the device at a time by default; `-q N` keeps up to 8 together, tested on
  x86_64 only ([docs/INFLIGHT.md](docs/INFLIGHT.md)); MSI-X is tested with injected faults, on
  x86_64 only ([docs/MSIX.md](docs/MSIX.md));
- timing is published only for this driver, measured in an emulated VM (see
  [Real-time behaviour](#real-time-behaviour)); nothing measures QNX itself or compares it with
  other software (QNX non-commercial licence, s. 4.6(i)).

## At a glance

| | Result | Evidence |
|---|---|---|
| Correct crypto | NIST SP 800-38A vectors pass; 75/75 random requests byte-identical to OpenSSL | [`evidence/demo-run.log`](evidence/demo-run.log) scene 2 |
| Unchanged applications | 12/12 qcrypto checks, hw output == `qcrypto-openssl-3.so` | scene 3 |
| Stock OpenSSL and cryptodev programs | A backend plugin for QNX's `devcrypto` service puts the device behind `/dev/crypto`: 16/16 checks, `openssl enc -engine devcrypto` byte-identical to software, a `/dev/crypto` client gets 150/150 correct results across a driver kill | [docs/DEVCRYPTO.md](docs/DEVCRYPTO.md), [`evidence/devcrypto-run.log`](evidence/devcrypto-run.log) |
| Survives driver crashes | `SIGSEGV` + `SIGKILL` under load: 200/200 round trips correct | scene 4 |
| MSI-X | Two vectors: completions wake a priority-63 thread, configuration changes a priority-10 one. A refused vector means a clean restart on the interrupt line; a misrouted one makes the driver slow, not wrong. 36/36 checks, and 23/23 on a device with one vector and on one without MSI-X | [docs/MSIX.md](docs/MSIX.md), [`evidence/msix-run.log`](evidence/msix-run.log), [`evidence/msix-variants.log`](evidence/msix-variants.log) |
| Live view | `vctop`: device, interrupts, each client's priority, sessions, rate and refusals, restarts with the measured gap, the guard's decisions; one read-only `devctl` per refresh | [docs/LIVE.md](docs/LIVE.md), [`evidence/live-run.cast`](evidence/live-run.cast) |
| Several requests in the device | `-q 4`: four clients get +33 % (64 KiB) and +51 % (4 KiB) requests/s, faster in 5 of 5 alternating pairs. At `-q 4` and `-q 8`: 2400 results compared with OpenSSL, 64 clients killed with requests in the device, sessions destroyed and descriptors closed mid-request, the last slot kept for a more urgent client, completions on the wrong MSI-X vector: all correct. The cost: an urgent client can wait behind more requests, so the default stays one at a time | [docs/INFLIGHT.md](docs/INFLIGHT.md), [`evidence/inflight-run.log`](evidence/inflight-run.log) |
| Real-time behaviour | Completions are woken by interrupt (the status page counts how each was found); priority inheritance measured: a client at priority 30 is served by a driver thread at 30, one at 7 at 7 | scene 5 (`vcadv prio`) |
| Real use case | OTA image authenticated, decrypted on the device, installed across two driver crashes; same SHA-256; tampered copy rejected, nothing written | scene 7 |
| Secured messages, two ECUs | Two QEMU guests on a UDP link: 299/300 genuine frames accepted and 1 dropped (fail closed) while the drivers on both ECUs are killed and the receiver's is down for 5 s; 5/5 attacks rejected (forged, wrong key, bit flip, replay, forged while the driver is down); 0 wrong verdicts, scored against the sender's own record. Same result in 3 of 3 logged runs. AES-CMAC on the device matches the RFC 4493 vectors and OpenSSL (1000/1000) | [`evidence/ecu-run.log`](evidence/ecu-run.log), scene 10 |
| SecOC measurement series | 11 runs on the two ECUs: 26,956 genuine frames accepted at send rates up to 722 frames/s, 2,496/2,496 attack frames rejected (six kinds, all 192 bit positions), 0 wrong verdicts. With 8 driver crashes and a 5 s outage, no frame accepted unchecked. Under load, a receiver at priority 30 is verified in 1.1 ms (median) instead of 5.6 ms at priority 10. 20,000 random CMACs equal to OpenSSL's | [docs/SECOC.md](docs/SECOC.md), [`evidence/secoc-series.log`](evidence/secoc-series.log) |
| Production start-up | QNX SLM starts, restarts (150/150 correct) and stops the driver | scene 8, [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml) |
| Hostile clients | 86 adversarial checks; 1 000 000 fuzzed messages: 0 crashes, 0 hangs, 0 leaked device sessions, all oracle checks correct | scene 6, [`evidence/fuzz-run.log`](evidence/fuzz-run.log) |
| Two architectures | Same source on aarch64le (QEMU `virt`) over a new virtio-mmio transport | [`evidence/aarch64-run.log`](evidence/aarch64-run.log), [docs/AARCH64.md](docs/AARCH64.md) |
| Optional learned guard | Contains abuse that stays inside the quotas (churn, hoarding, id probing, descriptor abuse, priority abuse); no normal process limited. A new client during hoarding: 2 failed known-answer tests without it, 0 with it. Only a little better than simple rules plus a z-score combined | [docs/AI.md](docs/AI.md), [`evidence/vcguard/`](evidence/vcguard/) |
| Device switching and provider selection | Two virtual devices in one Arm guest, optional strict AES provider selection, a full previous installation preserved on failure and 250 successful round trips in a separate concurrent test | [docs/PAIR.md](docs/PAIR.md) |
| Designed failure behaviour | Of 57 failure modes, 47 have automated tests or recorded runs. The table identifies the remaining reviews, manual test and open limits. | [docs/SAFETY.md](docs/SAFETY.md) |

**New to QNX drivers?** The [codelab](codelab/qnx-virtio-crypto-driver/qnx-virtio-crypto-driver.md)
(in the format of the official QNX codelabs) takes you from an empty folder to this driver running
in QEMU, then through it step by step: libpci, DMA memory, virtqueues, interrupt thread, resource
manager, least privilege, crash recovery and hostile clients. Every expected output in it is from
a real run from scratch.

## Why QNX makes this possible

Five QNX decisions do the real work here:

1. **A driver is an ordinary process.** When it crashes, QNX reclaims its memory and pci-server
   releases its device; a supervisor or QNX SLM starts a fresh one, which resets the device.
   Applications see one reconnect, not a system reset (scenes 4, 7, 8). This is process-level
   isolation: without an SMMU, nothing stops a device DMA that is still pending at the moment of
   a hard crash (see [Limitations](#limitations)).
2. **Message passing is the only link.** Applications and driver share no memory. Each request
   is one `devctlv()` message, and the driver's thread runs at the priority of the client it
   serves (priority inheritance, measured in scene 5).
3. **Resource managers know when a client dies.** The driver keeps each client's device sessions
   in its open-file control block. When a client process dies, QNX closes it and the driver frees
   that client's sessions.
4. **Least privilege for drivers.** After start-up the driver keeps one process ability
   (interrupts, `procmgr_ability`), locks everything else away, including port I/O, and, started with `-U uid:gid` as in
   the demo and the SLM configuration, stops being root.
5. **One crypto API for everything.** Applications use qcrypto; `qcrypto.conf` decides per
   program whether a request goes to the device or stays in software, without code changes.

How each one maps to code: [table below](#why-this-is-a-qnx-driver-not-just-a-linux-port).

## Category fit

- **Low-level Software: a device driver.** QNX OS 8.0's Driver Development Kits cover character
  I/O and UART, I2C, SPI, HID, touch, network, CAN and Screen
  ([DDK guide](https://www.qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.ddk/topic/about.html)).
  There is no DDK class for virtio or crypto devices, so `devc-vcrypto` is built on the documented
  driver building blocks of QNX SDP 8.0, the same ones those DDKs use:
  - `libpci` / `pci-server` for discovery and BAR mapping;
  - the resource-manager framework (`resmgr`, `iofunc`, `dispatch`) for `/dev/vcrypto`;
  - the kernel's interrupt and physical-memory APIs (`InterruptAttachThread`, `InterruptWait`,
    `mmap(MAP_PHYS)`, `mem_offset64`).

  The organisers confirmed on the hackathon forum that a driver built this way, on the
  resource-manager framework without a DDK library, fits Low-level Software
  ([forum thread](https://qnx.devpost.com/forum_topics/45999-does-a-driver-built-on-the-resource-manager-framework-without-a-ddk-library-fit-low-level-software)).
- **Why not only a devcrypto plugin?** QNX 8.0 also has `devcrypto`, a `/dev/crypto` service with a
  plugin API for software or hardware backends
  ([docs](https://qnx.com/developers/docs/8.0/com.qnx.doc.qnxos.devcrypto/topic/manual/devcrypto_intro.html)).
  The driver is a resource manager of its own for three reasons: it runs in its own process
  with its own abilities, so a device fault restarts only the driver; qcrypto is the API QNX
  applications already use, with per-program routing in `qcrypto.conf`; and the driver can keep
  per-client state (sessions, limits, telemetry, the priority it served each client at). A
  `devcrypto` backend that forwards to `/dev/vcrypto` then makes the device usable through that
  API as well, without giving the `devcrypto` process any hardware access:
  [built and tested](docs/DEVCRYPTO.md).
- **QNX-specific technologies** (bonus): message passing with priority inheritance, a resource
  manager with a custom OCB, microkernel fault isolation, `procmgr_ability`, `SCHED_FIFO`
  interrupt service threads, MSI-X through libpci's capability modules, System Launch and
  Monitor, a `mkqnximage` option, qcrypto routing, a `devcrypto` backend plugin, `slog2`.

## Judging criteria and where to find the evidence

| Criterion | What to look at |
|---|---|
| **Technological implementation** | <ul><li>A complete driver: virtio 1.x modern PCI and virtio-mmio transports, split virtqueues, DMA bounce buffer, MSI-X with a tested fallback to the interrupt line, session management, start-up reclaim after a crash.</li><li>Optionally up to 8 requests in the device (`-q`): clients stay reply-blocked in QNX message passing, completions are collected at the waiting client's priority, and the last slot is kept for a more urgent client ([docs/INFLIGHT.md](docs/INFLIGHT.md)).</li>
<li>A qcrypto plugin and a `devcrypto` (`/dev/crypto`) backend, both with transparent reconnect.</li><li>86 adversarial checks, a 1 000 000-message fuzzer with an OpenSSL oracle, and fault injection for the paths a healthy device never takes.</li><li>Evidence: [`evidence/`](evidence/), [code tour](#code-tour).</li></ul> |
| **Design** | <ul><li>For the integrator: one config line, a plain-text status page (`cat /dev/vcrypto`), a live view (`vctop`), an SLM configuration and a `mkqnximage` option.</li><li>A strict process boundary: the plugin and the driver share no memory, only messages. Clients are untrusted.</li><li>Failure behaviour is written down with the test or review that covers it ([docs/SAFETY.md](docs/SAFETY.md)).</li></ul> |
| **Potential impact** | See [Why it matters](#why-it-matters). In short: QNX guests in consolidated vehicle computers and in virtualised development and CI can use the host's crypto engine through a standard device, with no application changes (in these tests the engine is QEMU's software backend). A driver crash does not take the system down. Scene 10 shows it as a use case: two ECUs exchange authenticated frames, attacks are rejected, and both drivers are killed without a wrong verdict. |
| **Innovation & AI creativity** | <ul><li>A crypto driver built to be killed: unprivileged, restartable under load, with per-client isolation, and with the experiments that show where that holds and where it stops. (The QNX SDP 8.0 has no virtio-crypto driver; checked 10 Dec 2026.)</li><li>An optional learned guard, `vcguard`, trained *on the QNX target* in plain C from normal traffic only. It can only *tighten* a misbehaving client's limits, through the driver; its model is sealed with the project's OTA tool and installed through the device it protects. Its limits are measured and published ([docs/AI.md](docs/AI.md)).</li></ul> |

## Why it matters

- **Vehicles consolidate.** Cars and machines are moving from dozens of control units to a few
  large SoCs. Several operating systems run on them side by side under a hypervisor, and the
  guests still need crypto:
  - authenticated and encrypted OTA updates (UN R156 asks that the authenticity and integrity
    of updates be protected; it does not require encryption or crypto hardware);
  - message authentication such as AUTOSAR SecOC (a SecOC-style demo between two guests is
    scene 10);
  - TLS to back-end services;
  - storage encryption.

  The host usually owns the crypto engine. **virtio-crypto** is the OASIS-standard way to pass it
  into a VM, and Linux guests have had a driver for years. The QNX SDP 8.0 has none.
- **No application changes.** Applications keep the standard qcrypto API. Integrators choose
  per program, in `qcrypto.conf`, what runs on the device and what stays in software.
- **Crash isolation, shown live.** A fault in the crypto driver costs one process restart, not
  an ECU reset. Applications see no failed operation in the crash scenes (scenes 4, 7 and 8).
- **Engineering evidence that a cybersecurity process can reuse.** ISO/SAE 21434 asks for
  threat analysis and verified countermeasures. [docs/SAFETY.md](docs/SAFETY.md) lists every
  failure mode with its detection, its reaction and the test or review that covers it. It is not a
  certified safety case; it is the material one would start from.
- **Who would use it:**
  - integrators of QNX guests on a hypervisor that offers a virtio-crypto backend;
  - teams that run QNX in QEMU/KVM for development and CI and want the same crypto path as on
    the target.

## Architecture

```
 app (qcrypto API, unchanged)          app tagged "sw"          OpenSSL, cryptodev programs
        │ qcrypto_cipher_request("aes-256-cbc", tag "hw")              │ ioctl(CIOCCRYPT)
        ▼                                     ▼                        ▼
 libqcrypto ── qcrypto.conf: vcrypto tags=hw ─┴─ openssl-3 tags=*   /dev/crypto (QNX devcrypto)
        │                                                              │
 qcrypto-vcrypto.so  (plugin, in the app's process)        devcrypto-vcrypto.so (backend plugin)
        │ devctlv(DCMD_VCRYPTO_CIPHER)  ◄── QNX message passing, the only link ──┘
        ▼
 devc-vcrypto  (resource manager, own process, uid 100, one ability, /dev/vcrypto 0660)
        │ split virtqueues, DMA bounce buffer                            ▲ per-client telemetry,
        │ MSI-X: completions → thread at 63, config changes → at 10      │ tighten-only limits
        ▼                                                                │
 virtio-crypto device: PCI on x86_64, virtio-mmio on AArch64        vcguard (uid 101, optional)
                                                                    vctop (read-only live view)
```

## Design decisions

| Decision | Why | Cost |
|---|---|---|
| Driver in its own process, plugin talks to it only by messages | A driver fault cannot corrupt an application, and the driver can be restarted under load (scenes 4, 7, 8) | One message round trip per request |
| Bounce buffer instead of mapping client memory for DMA | The device never sees application memory; keys and data are wiped after each request | One copy per request |
| One data request in the device by default, up to 8 with `-q` | One at a time gives an urgent client the smallest bound: it waits for at most the one request already in the device. With `-q` each request has its own slot, the client waits in QNX message passing, and the last free slot is kept for a more urgent client ([docs/INFLIGHT.md](docs/INFLIGHT.md)) | At `-q 4` an urgent client can wait behind up to 3 requests already in the device; the default gives up the throughput of several clients (with four clients, `-q 4` gave +33 % at 64 KiB and +51 % at 4 KiB) |
| Exit on device timeout instead of recovering in place | After a timeout the ring state is unknown; a fresh instance resets the device | A restart, which the plugin hides from applications |
| `/dev/crypto` through a backend plugin that is a *client* of the driver | One owner of the hardware: the `devcrypto` process gets no I/O privilege, no PCI access and no DMA memory, and a driver restart is repaired inside the plugin | Through `/dev/crypto` the driver sees one client, the `devcrypto` process |
| Two MSI-X vectors on two threads | The completion thread reads no device register and cannot be delayed by configuration interrupts; a refused vector is detected by reading it back | Start-up has a second path, tested with injected faults ([docs/MSIX.md](docs/MSIX.md)) |
| The learned guard can only tighten, through the driver | A wrong or compromised model can make the service stricter for one client, never weaker | False positives are sticky until the process exits |

## Code tour

| File | Function | What to look for |
|---|---|---|
| [`driver/virtio_pci.c`](driver/virtio_pci.c) | `virtio_pci_find` | `pci_device_find`, `pci_device_attach(EXCLUSIVE_OWNER)`, the walk of the virtio vendor capabilities, BAR mapping |
| | `virtio_mmio_find` | the same device on AArch64 without PCI |
| | `dma_alloc` | `mmap(MAP_PHYS\|MAP_ANON)` + `mem_offset64`, uncached on non-x86 |
| | `vq_submit`, `vq_submit_at`, `vq_poll_used` | the split virtqueue, with memory barriers; `vq_submit_at` puts a chain in a slot's own descriptors |
| | `virtio_pci_msix_on`, `msix_open` | MSI-X through libpci's capability module: enable all-or-nothing, read the interrupt numbers, turn it off again on any refusal |
| [`driver/vcrypto_hw.c`](driver/vcrypto_hw.c) | `irq_thread` | `InterruptAttachThread` + `InterruptWait`: an interrupt service thread at `SCHED_FIFO`; with MSI-X only `InterruptUnmask`, on the line the ISR ack around it |
| | `cfg_thread`, `config_changed` | the second MSI-X vector: configuration changes on their own low-priority thread |
| | `submit_and_wait` | kick and sleep until the interrupt thread signals; device timeout marks the device broken |
| | `vcrypto_hw_cipher_post`, `collect_locked` | `-q`: a slot per request with its own descriptors, the kept last slot, completions matched to slots by head descriptor, the device timeout for every request in flight |
| | `pulse_completion` | the interrupt thread wakes the dispatch thread with a pulse at the priority of the most urgent client waiting |
| | `vcrypto_hw_reclaim` | a new instance destroys the sessions a killed one left in the device |
| | `vcrypto_hw_close` | orderly shutdown: destroy sessions, reset the device, turn off bus mastering |
| [`driver/main.c`](driver/main.c) | `devctl_checked` | rejects combine messages and checks open mode before any parsing |
| | `devctl_handler` | validates every length and id against the received size; `MsgReplyv` with 3 IOVs |
| | `cipher_done`, `completion_pulse` | `-q`: the client stays reply-blocked (`_RESMGR_NOREPLY`) and is answered from the slot's bounce buffer when the device returns its request |
| | `ocb_calloc`, `ocb_free` | the custom OCB: sessions belong to a descriptor and die with it |
| | `drop_privileges` | `procmgr_ability`: keep only `interrupt`, lock, drop root; on x86 the dispatch thread gives up port I/O first |
| | `revoke`, `session_limit` | tighten-only limits from a monitor; the optional fail-safe quota |
| | `case DCMD_VCRYPTO_WATCH` | a viewer's read-only snapshot: same access rule as the telemetry, never counted as a monitor's poll |
| [`plugin/qcrypto_vcrypto.c`](plugin/qcrypto_vcrypto.c) | `plugin_init` | registers only the algorithms the device advertises |
| | `dev_cipher`, `reconnect` | one `devctlv` per request; reconnect and a safe single retry after a driver restart |
| [`plugin/devcrypto_vcrypto.c`](plugin/devcrypto_vcrypto.c) | `plugin_init` | loads QNX's `devcr-openssl.so` first, then registers the device's algorithms over it |
| | `pool_get`, `pool_shed` | a shared pool of device sessions behind any number of `/dev/crypto` sessions; shrinks when a monitor lowers the quota |
| | `request`, `cmac_update` | reconnect and repeat after a driver restart; AES-CMAC from the device's AES-CBC |
| [`tools/vctop.c`](tools/vctop.c) | `snapshot`, `analyse` | one read-only `devctl` per frame; events are the differences between two snapshots |
| [`tools/vcsecoc.c`](tools/vcsecoc.c) | `cmac_open`, `cmac` | AES-CMAC (RFC 4493) composed from the device's AES-CBC through qcrypto: subkeys from one encrypted zero block, then one CBC request per message |
| | `verify_frame` | MAC first (constant-time compare), then freshness; a failed MAC changes no state; device unavailable means drop, never accept |
| | `cmd_score` | ground truth from the sender's own record, not from anything in the frame |
| [`tools/vcguard.c`](tools/vcguard.c) | `cmd_train`, `score_ens`, `canaries` | on-target training, the ensemble score, the canary gate |
| | `contain`, `set_limit` | tighten-only containment through `DCMD_VCRYPTO_CLIENT_LIMIT` |

There are about 11 700 lines of C: 4 400 in the driver, the two plugins and the ABI header, and
the rest in the tools and tests. The build uses `-Wall -Wextra -Wshadow` and has no warnings.

## Quick start

Requirements:
- QNX SDP 8.0 (free non-commercial licence), with `qnxsdp-env.sh` sourced or `QNX_SDP` set.
- QEMU ≥ 7 with `virtio-crypto-pci`.
- Linux, or Windows with Git Bash.

```bash
# 0. once: an ssh key and a QNX 8.0 x86_64 image (the stock image already contains
#    libqcrypto, qcrypto-openssl-3.so and pci-tool)
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519          # or set QNX_SSH_KEY to another key
mkdir -p ~/qnx-image && cd ~/qnx-image
source ~/qnx800/qnxsdp-env.sh
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=$HOME/.ssh/id_ed25519.pub
cd -

# 1. boot QNX with a virtio-crypto device (Linux: foreground with the serial console,
#    use a second terminal for the next steps; KVM is used if available)
scripts/start-qemu.sh ~/qnx-image
# Windows (PowerShell), waits for "Startup complete":
#   powershell -ExecutionPolicy Bypass -File scripts\start-qemu.ps1 -Image C:\path\to\qnx-image [-Accel whpx]

# 2. build with qcc and copy to the target (defaults: QNX_SDP=~/qnx800, ssh root@127.0.0.1:2222,
#    target dir /tmp/vc; every value can be overridden, see scripts/env.sh)
scripts/dev.sh build
scripts/dev.sh deploy

# 3. the live demo in one terminal (at least 100 x 34 characters): the driver's dashboard on
#    top, the scenario below; copies QNX's devcrypto service from your SDP to the target
scripts/live.sh

# 3b. or the scripted demo, scene by scene (1-9 and 11; scene 8 copies slm from your SDP to
#    the target, scene 11 devcrypto; scene 9 needs a sealed model: scripts/guard.sh data, train, ship)
scripts/demo.sh

# 4. scene 10, two ECUs: stop the single guest, boot two guests linked by a UDP "bus"
#    (Windows script; both boot the same image with -snapshot), then
#   powershell -ExecutionPolicy Bypass -File scripts\start-ecu-pair.ps1 -Image C:\path\to\qnx-image
scripts/demo-ecu.sh setup
scripts/demo-ecu.sh run
```

On the target, by hand:

```sh
cd /tmp/vc
./devc-vcrypto -U 100:100 -G 101   # daemonizes; -d foreground, -v verbose, see -h
cat /dev/vcrypto                   # status page
./vctop                            # the live view (q or Ctrl-C to leave; -1 for one plain snapshot)
./vctest kat
./vctest cross 25
export LD_LIBRARY_PATH=/tmp/vc QCRYPTO_CONF=/tmp/vc/qcrypto.conf
./vcdemo check
./vcdemo loop 200
./vcadv malformed                  # also: session, io, conc 6 150, kill 10, prio, watch
./vcfuzz 250000 1 4                # 4 processes x 250 000 random messages, seed 1
./vcbench load 2000 4              # timing of this driver (not of QNX), see Real-time behaviour
./vcota keygen k; ./vcota seal k image image.sealed; ./vcota install k image.sealed installed
```

`make ARCH=aarch64le` builds every component for AArch64. On QEMU `virt` the driver uses the
virtio-mmio transport (`devc-vcrypto -M qemu-virt`); see [docs/AARCH64.md](docs/AARCH64.md).

## Why this is a QNX driver, not just a Linux port

| QNX feature | How it is used |
|---|---|
| **Resource manager** (`resmgr`/`iofunc`) | `/dev/vcrypto` serves a text status page through `read()`/`pread()` and sessions/cipher operations through `devctl()`.<br><br>A custom OCB tracks each client's sessions. When a client closes the device or **dies**, the kernel closes its OCB and the driver destroys that client's device sessions. |
| **Message passing** | The plugin and the driver share no memory and no state. Each request is one `devctlv()`: header, IV and data are gathered straight from the application's buffers, and the result is scattered straight into its output buffer.<br><br>The driver works in place in its receive buffer and answers with `MsgReplyv` (3 IOVs). Priority inheritance through message passing means the driver serves a request at the client's priority. The driver records the priority its dispatch thread actually ran at per client, and `vcadv prio` (scene 5) checks it for a client at priority 30 and one at 7.<br><br>With `-q`, a client's request goes into the device and the handler returns `_RESMGR_NOREPLY`: the client stays reply-blocked in the kernel while the one dispatch thread takes the next message, and the interrupt thread's pulse carries the priority of the most urgent client waiting ([docs/INFLIGHT.md](docs/INFLIGHT.md)). |
| **Microkernel fault isolation** | Scene 4 of the demo: the driver is killed with `SIGSEGV`, then with `SIGKILL`, while an application encrypts. The supervisor restarts it, and the plugin reconnects, re-keys and keeps its CBC chaining state.<br><br>Result: **200/200 round trips correct** across both crashes. |
| **Least privilege** | After initialisation the driver keeps only the `interrupt` ability (`procmgr_ability`, locked); port I/O is denied too. On x86, libpci needs port I/O for PCI config space: only the signal thread keeps that I/O privilege level, for the orderly shutdown, and it never handles a client message. The thread that parses client messages and the interrupt thread give it up before the driver is ready. With `-U uid:gid` it also stops running as root.<br><br>The node is `0660`, owned by that uid/gid. See [Security model](#security-model). |
| **libpci / pci-server** | `pci_device_find/attach(EXCLUSIVE)`, BAR mapping through `pci_device_map_as`, a walk of the virtio vendor capabilities through `pci_device_cfg_rd*`, and bus mastering. Bus mastering is turned off again on shutdown.<br><br>MSI-X goes through libpci's capability module (`pci_device_read_cap`, `cap_msix_*`, `pci_device_cfg_cap_enable`); pci-server allocates the interrupts and takes them back when the driver dies ([docs/MSIX.md](docs/MSIX.md)). |
| **Interrupts** | Interrupt service threads: `InterruptAttachThread` + `InterruptWait` in a dedicated `SCHED_FIFO` thread (priority 63, the highest unprivileged priority; set with `-P`). The QNX 8.0 programmer's guide calls this the preferred method ([docs](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/inthandler_Thread_or_Event.html)). No code runs in kernel ISR context.<br><br>With **MSI-X** (used where the device and libpci offer it) completions and configuration changes have their own vectors and threads, and the completion thread reads no device register. On the **interrupt line** (the fallback, or `-I intx`) the thread acknowledges through the ISR register, calls `InterruptUnmask` and reads the ISR register once more, so a completion during the unmask cannot leave the line stuck.<br><br>If the kernel refuses the attach, the thread falls back to `InterruptAttachEvent`, and then to polling. The status page shows which one is in use: `irq 260 (MSI-X, 2 vectors, interrupt service thread)` or `irq 10 (interrupt service thread)`. |
| **Physical memory for DMA** | `mmap(MAP_PHYS\|MAP_ANON)` + `mem_offset64()` for the rings and the bounce buffer. The memory is uncached on non-x86. Keys and plaintext are wiped from the bounce buffer and the receive buffer after every request, including on error paths. |
| **qcrypto plugin API** | `qcrypto_plugin_ops`, `register_algorithm()`, and the cipher ops `init/encrypt/decrypt/final`. Algorithms are registered only if the device advertises them in `cipher_algo_l`.<br><br>When a context is re-initialised with the same key and direction, it keeps its device session. |
| **qcrypto.conf tags** | Per-program routing: `vcrypto tags=hw` / `openssl-3 tags=*`. If the driver isn't running, the plugin registers nothing and qcrypto falls through to software. |
| **devcrypto plugin API** | `devcrypto_plugin_ops_t`, `devcrypto_plugin_register_algorithm()`: a backend for QNX's `/dev/crypto` service that stacks on QNX's own software plugin and sends AES-CBC and AES-CMAC to the driver. Stock OpenSSL reaches the device through QNX's `devcrypto` engine ([docs/DEVCRYPTO.md](docs/DEVCRYPTO.md)). |
| **SLM, mkqnximage** | [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml) starts the driver once `/dev/pci` exists, holds back dependants until `/dev/vcrypto` exists, and restarts it after a crash (scene 8). [`config/mkqnximage/opt_vcrypto`](config/mkqnximage/opt_vcrypto) adds the driver, the plugin and a `qcrypto.conf` to an image. |
| **slog2, procmgr_daemon, signals** | Logs go to slog2. `SIGTERM` is handled by a `sigwait()` thread that performs an orderly shutdown: it destroys every device session, resets the device and turns off bus mastering. |

## Results (QNX OS 8.0.0 x86_64 in QEMU)

The full log of one run of all nine demo scenes is in [`evidence/demo-run.log`](evidence/demo-run.log)
(recorded on the interrupt line, before MSI-X support). The same scenes and scene 11 with the
final build, MSI-X in use, followed by the adversarial tests and a 240 000-message fuzzer pass
on the same driver, are in [`evidence/demo-run-msix.log`](evidence/demo-run-msix.log)
(`bash scripts/regress.sh`; check it offline with `node tests/check-demo.cjs`): the same
results, 0 errors, 0 completions found by the watchdog.

- **NIST SP 800-38A** CBC-AES128/256 known-answer tests: PASS. ECB and CTR are reported as skipped because the
  QEMU builtin backend offers only CBC.
- **Device == OpenSSL**: 75/75 random requests (1 B to 64 KiB, AES-128/192/256-CBC), and decrypt(encrypt(x)) == x.
- **Through qcrypto**: 12/12 checks.
  - Covered: 3 key sizes × (no padding, PKCS7, ISO 7816, and in-place `in == out`).
  - Output is byte-identical to `qcrypto-openssl-3.so`, with random sizes and odd chunking (1 B to 70 KB per update).
- **Through `/dev/crypto`** (scene 11, [`evidence/devcrypto-run.log`](evidence/devcrypto-run.log);
  `node tests/check-devcrypto.cjs`): 16/16 checks with the cryptodev ioctls only.
  - AES-CBC known answers, 200 random requests against OpenSSL (some above 64 KiB), AES-CMAC
    against RFC 4493 and 200 random tags against OpenSSL's CMAC.
  - SHA-256 and HMAC still work and stay in software: the plugin stacks on QNX's own.
  - 100 `/dev/crypto` sessions on a 16-entry pool of device sessions; 4 threads in parallel.
  - A client keeps running across a `SIGKILL` of the driver: 150/150 round trips correct.
  - Stock `openssl enc -engine devcrypto`: 3 MiB in 769 device requests, identical to software.
- **Crash recovery**: two driver crashes under load; the application saw 0 failed operations.
  - The new instance reclaims the device sessions the crashed one left behind.
- **MSI-X** ([`evidence/msix-run.log`](evidence/msix-run.log); `node tests/check-msix.cjs`):
  36/36 checks in nine cases.
  Normal start, the interrupt line on request, three kills in a row, a missing capability
  module, and four injected faults: no vectors, a refused queue vector, a refused
  configuration vector, and completions on the wrong vector (the watchdog finds all 355, 0
  errors).
  Two more boots with other devices ([`evidence/msix-variants.log`](evidence/msix-variants.log)):
  23/23 checks. With a single vector it carries the virtqueues; without the MSI-X capability
  the driver uses the interrupt line. In both, 0 completions found by the watchdog.
- **Several requests in the device** ([`evidence/inflight-run.log`](evidence/inflight-run.log);
  `node tests/check-inflight.cjs`; [docs/INFLIGHT.md](docs/INFLIGHT.md)):
  - `vcadv depth` 9/9 at `-q 4` and at `-q 8`: 1200 results each compared with OpenSSL, 32
    clients killed with requests in the device, a session destroyed and a descriptor closed
    mid-request, a priority-30 client while the device is full.
  - At `-q 4`: the 92 adversarial checks, `vccombo` and 240 000 fuzzed messages, 0 errors.
  - Four clients, five alternating pairs: 520 to 694 requests/s at 64 KiB (+33 %), 1943 to
    2925 at 4 KiB (+51 %). One client gains nothing.
  - The cost, for a priority-30 client under load: at most 5 background requests complete
    between two of its reads instead of 2.
  - Completions on the wrong MSI-X vector at `-q 4`: 3,939 requests, 0 failed, all found by
    the watchdog.
- **Hostile clients** (scene 6, `tests/`): 86 checks pass, plus 5 fuzzing invariants.
  - 54 malformed-request checks.
  - 17 session-abuse checks, including a per-process quota.
  - 9 I/O-semantics checks.
  - 2 combine-message attacks.
  - 3 concurrency checks: 6 processes plus 8 threads in parallel, checked against OpenSSL.
  - 1 check that kills clients in the middle of a request.
- **Fuzzing** (`tests/fuzz.c`): **1 000 000 random messages** from 4 parallel processes (seed 20261210):
  - 0 driver crashes or restarts, 0 hangs, 0 leaked sessions.
  - All 15 628 OpenSSL oracle checks made during fuzzing were correct.
  - Most random messages are refused at validation, which is the point. The oracle checks cover the requests that are accepted.
  - Scene 6 of the demo runs a shorter 100 000-message pass. Log: [`evidence/fuzz-run.log`](evidence/fuzz-run.log).
- **Use case: OTA update** (scene 7, `tools/vcota.c`):
  - A 12 MiB update image is authenticated (HMAC-SHA256), decrypted on the device and installed
    atomically while the driver is killed twice (`SIGSEGV`, `SIGKILL`).
  - The installed image has the same SHA-256 as the original.
  - A copy with one flipped byte is rejected and nothing is written.
  - The HMAC covers the header, IV and ciphertext and is checked, with a secret key, against the
    tag at the end of the image. The decrypt pass computes it again over exactly the bytes it
    decrypts and must get the same verified value, so a file changed after the check is rejected
    too.
- **Use case: secured messages between two ECUs** (scene 10, `tools/vcsecoc.c`,
  [`evidence/ecu-run.log`](evidence/ecu-run.log)):
  - Two QNX guests in QEMU play two ECUs. Each has its own virtio-crypto device and driver. A
    QEMU `dgram` link (UDP on the host) between a second NIC in each guest plays the bus.
  - ECU A sends speed and brake frames every 150 ms. Each frame carries a data id, a 32-bit
    freshness counter and an AES-CMAC truncated to 64 bits, as in AUTOSAR SecOC. This is a
    SecOC-style demo, not an implementation of the AUTOSAR specification.
  - The device does AES-CBC only. `vcsecoc` composes AES-CMAC (RFC 4493) from it in the client,
    through the normal qcrypto API with tag `hw`; the driver and the plugin are unchanged. The
    self-test matches the four RFC 4493 examples and OpenSSL's own CMAC for 1000 random keys and
    messages.
  - ECU B accepts only its two configured data ids and parses strictly (exact length, version,
    payload length, zero padding). It checks the MAC first (constant-time), then that the
    counter is newer than the last accepted one for that id. A frame that fails any check
    changes no state.
  - The attacker runs on ECU A's side of the bus as uid 200, so it cannot read the key file
    (mode 0600); the scene shows the "Permission denied". It reads every frame on the bus (in
    the demo: the sender's record of the frames it sent) and sends a forged frame (250 km/h with
    a guessed MAC), a frame with a correct CMAC under its own key, a recorded frame with one bit
    flipped, and the first recorded frame again (replay). All are rejected, and the forged
    frames do not disturb the counter: the next genuine frame is accepted.
  - During the run the receiver's driver is killed with `SIGSEGV`, the sender's with
    `SIGKILL`, and then the receiver's driver is stopped and kept down for 5 s. Frames that
    arrive while the device is gone are dropped, never accepted unchecked ("fail closed"); a
    forged frame sent in that window is rejected once the driver is back. Each step waits for the
    sender's progress, and the script fails the run if fewer than 20 frames are left after the
    last fault.
  - Scoring uses ground truth from outside the protocol: the receiver writes every verdict to a
    file, and `vcsecoc score` compares it with the sender's own record of what it sent. The
    first arrival of a sent frame is genuine; anything else, including a second copy, is an
    attack. Result in each of 3 logged runs: 300 frames sent, 299 accepted, 1 dropped while the
    device was down, 5/5 attacks rejected, 0 wrong verdicts. Hand-made malformed frames and an
    unknown data id are rejected too (end of the log).
- **SecOC measurement series** ([`evidence/secoc-series.log`](evidence/secoc-series.log);
  `node tests/check-secoc.cjs`; [docs/SECOC.md](docs/SECOC.md)): the same two ECUs, 11 runs in
  one recording, each scored against the sender's and the attacker's own records.
  - The device's CMAC: the RFC 4493 vectors and 10,000 random messages equal to OpenSSL's CMAC,
    on each ECU.
  - Six send rates, 2,000 frames each: every frame received and accepted. The sender reached
    49 to 722 frames/s; its CMAC on the device, about 0.5 to 1 ms in this emulated VM, sets the
    limit.
  - An attack campaign: 2,000 frames of six kinds (forged, wrong key, bit flip, replay,
    malformed, unknown id), each of the 192 bits of a frame flipped at least four times. All
    rejected, all 4,000 genuine frames accepted.
  - Eight driver crashes and a 5 s outage, with 500 attack frames: 0 wrong verdicts; 4,956
    genuine frames accepted, 1 dropped and 43 lost in the full receive buffer while the
    receiver's device was down.
  - Under load from four priority-10 clients: a receiver at priority 30 is verified in 1.1 ms
    (median) instead of 5.6 ms at priority 10. With `-q 4` the load gets 37 % more requests
    through and the receiver's median rises to 1.9 ms.
  - The checker adds up every count across sender, attacker, receiver and score, and rejects
    16 altered copies of the log.
- **Production start-up** (scene 8): QNX SLM starts the driver from
  [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml), restarts it after `SIGSEGV` and
  `SIGKILL` (150/150 round trips correct), and stops it in order with `slmctl`.

**Timing: only this driver, and no comparisons.** The QNX non-commercial licence (s. 4.6(i))
does not allow publishing performance evaluations of QNX software. On the hackathon forum the
organisers explained that measurements of an entrant's own software are fine
([thread](https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0)). So this repository publishes the timing of `devc-vcrypto` itself
(see [Real-time behaviour](#real-time-behaviour)) and nothing that measures QNX or compares the
driver with QNX's software crypto. The live view (`vctop`) and its recording show request rates
and restart gaps of this driver and its supervisor script, in the same emulated VM.
`vctest bench` and `vcdemo bench` compare the device with
OpenSSL; they are in the repository so that you can measure on your own system, and their
results are not published here.

## Security model

| | |
|---|---|
| **Trust boundary** | Clients are untrusted. Every length, IV size, key size, session id and open mode is checked before the device is touched.<br><br>Requests that are part of a combine message are rejected. Until this was fixed, such a message let a client make the driver read and write past its receive buffer. The regression test is `tests/combo.c`. |
| **Who may use the device** | `/dev/vcrypto` is `0660` and belongs to the `-U uid:gid` of the driver, so access is granted through group membership. Root clients are always allowed.<br><br>`O_RDONLY` descriptors may only read the status page and `DCMD_VCRYPTO_INFO` (and, for root or the monitor uid, `DCMD_VCRYPTO_CLIENTS` and the viewer's snapshot `DCMD_VCRYPTO_WATCH`; another user of the device gets `EPERM`, `vcadv watch`). |
| **Isolation between clients** | Sessions belong to the descriptor that created them. Another descriptor or process gets `ENOENT` for them, and they are destroyed when the descriptor closes.<br><br>Quotas: 64 sessions per descriptor and 64 per process; the device has 256 in total. |
| **Driver privileges** | After init, only the `interrupt` ability remains, locked; on x86 only the signal thread keeps port I/O (for the shutdown). The driver drops root with `-U`. `pidin -f anU` shows the uid. |
| **Key material** | The driver copies a key into the DMA bounce buffer for the duration of one control request and then wipes it. It never stores a key. The receive buffer is wiped after every request, including errors.<br><br>The **plugin** keeps a copy of the key in the application's own process for the lifetime of the qcrypto context. This lets it re-create its session transparently after a driver restart. The copy is compared in constant time and wiped when the context is released.<br><br>`make PLUGIN_NO_KEY_CACHE=1` (after `make clean`) builds a plugin that keeps **no** key copy. After a driver restart the next request then fails with `QCRYPTO_R_EIO`, and the application re-initialises the context with its key.<br><br>**Keys still pass through the guest.** virtio-crypto has no key handles: a session is created by sending the raw key to the device. Keys that never leave an HSM need a backend with key IDs; see Roadmap. |
| **Device memory safety** | On shutdown the device is reset and bus mastering is turned off before memory is freed (slog2: `bus mastering off`). The device is not trusted either: a completion must return the submitted descriptor and may not claim more bytes than the device may write, or the driver stops using the device.<br><br>After a hard crash (SIGKILL) the device may still hold ring addresses. QEMU completes requests synchronously, but on real hardware this window should be closed with the SMMU (`smmuman`); see Roadmap. |
| **Device timeout** | If the device does not complete a request within `-t` ms (default 5000), the ring state is unknown and a late DMA could corrupt the next request. The driver therefore exits rather than guess. The supervisor starts a fresh instance that resets the device, and clients reconnect. |

## Optional: a learned abuse guard (vcguard)

The driver is the product; `vcguard` is an optional second line of defence on top of it.

**The safety contract comes first.**
- The guard can only **tighten** one client's limits through the driver
  (`DCMD_VCRYPTO_CLIENT_LIMIT`). The driver refuses to loosen a limit, and floors keep every
  client working.
- Inference is bounded and branch-free. Bad input is flagged, never passed.
- A model that does not flag three canary attacks is refused.
- The model is shipped as a sealed `vcota` update and installed through the device it
  protects; vcguard checks its CRC, bounds and canaries when loading it. An older model
  version is refused by the driver.
- The guard runs as uid 101, not root.
- After a driver restart, vcguard re-applies the limits at the client's next active window.
- An optional fail-safe quota (`-F`) takes effect if the guard dies.

If the guard is wrong, the worst case is a limited client. The driver's static quotas hold
whatever the guard does.

**What it is for.** Quotas stop a client from taking *too much*. They do not stop abuse
*within* the limits, for example:
- session churn;
- four processes that each take 64 sessions until the device is full;
- probing session ids.

`vcguard` learns what normal use of `/dev/vcrypto` looks like from per-client counters the
driver exports (`DCMD_VCRYPTO_CLIENTS`).

**Results, in short** (one model, the first of five seeds that passes its own load checks;
seed 1 was refused by them):
- On a held-out recording it contains every attack process except 1 of 3 fuzzer processes
  and 2 of 3 very short vcadv processes, and no normal process.
- Live on QNX, four hoarders fill the device: without containment a new client fails its
  known-answer test (2 failed), with vcguard it passes (0 failed). A soak of 24 normal client
  runs contains nothing.
- **Honest comparison:** three hand-written rules plus a per-feature z-score, combined,
  contain nearly as much. vcguard is ahead on priority abuse and one vcadv process, and needs
  no attack knowledge. It does not reliably catch a client that behaves like a legitimate
  one, and a legitimate application left out of training gets limited.

Details, all numbers and the reproduction steps: [docs/AI.md](docs/AI.md) and
[docs/MODEL_CARD.md](docs/MODEL_CARD.md).

## Real-time behaviour

- **Priorities.** The dispatch thread runs at the priority of the client it serves, because
  priority inheritance comes with QNX message passing. The interrupt thread runs at
  `SCHED_FIFO` 63 (`-P`), the highest priority an unprivileged process can use, so no
  application thread up to 63 can delay the wake-up of a completed request. The thread does very
  little per interrupt: unmask and wake the requester (on the interrupt line it also reads the
  ISR status; with MSI-X it touches no device register).
- **Serialisation.** By default there is one data request in the device: one data queue and one
  dispatch thread. A high-priority client waits at most for the request that is already on the
  device; the request size limit (64 KiB, `max key / req` on the status page; the driver refuses
  larger requests) bounds that wait. With `-q N` up to N-1 requests of less urgent clients can be
  in the device ahead of it; the last free slot is kept for it, so it does not wait for a slot
  ([docs/INFLIGHT.md](docs/INFLIGHT.md)).
  Two exceptions issue several control requests in a row: a monitor's revocation (at most 63
  session destroys) and the start-up reclaim after a crash.
- **Measured** (`tests/bench.c`, log: [`evidence/bench-run.log`](evidence/bench-run.log)).
  A client at priority 30 sends 64-byte requests while clients at priority 10 send 64 KiB
  requests without pause. To be independent of timing, `vcbench` counts how many background
  requests the device completes between a status read before and one after each request. With
  one dispatch thread and QNX's priority-ordered message delivery the expected maximum is 2
  (one already taken before the request arrived, one before the second status read), whatever
  the number of background clients:

  | background clients at priority 10 | samples | background requests in between |
  |---|---|---|
  | 1 | 2000 | max 2 (0: 124, 1: 567, 2: 1309) |
  | 4 | 2000 | 1 sample at 3, the rest at most 2 (0: 5, 1: 25, 2: 1969, 3: 1) |

  So the expectation held in 3999 of 4000 samples. With 4 background clients, 1 of 2000 samples
  counted 3, and this happened in an earlier run with the previous interrupt code as well. My
  best explanation is the host pausing the client's virtual CPU between its two messages (the
  same log shows stalls of 8 to 28 ms); I have not proven it. Timing in the same log, median of
  2000 requests: 0.16 ms alone, 0.95 ms with one background client and 1.49 ms with four. With
  four clients the device is never idle, so the wait is about one 64 KiB request (median
  1.33 ms) plus the client's own request. The device cannot be pre-empted in the
  middle of a request, so a smaller request size limit (`VCRYPTO_MAX_DATA`, 64 KiB) would
  shorten that wait; it is not a driver option yet.
  These numbers come from QEMU emulating x86_64 on an Arm64 laptop: they describe this VM, not
  real hardware, and the tails (p99, max) include host noise. They show priority-ordered
  service with a measured blocking bound in this setup; they are not a worst-case execution
  time analysis and not a hard real-time guarantee.
- **No busy-waiting.** A requester sleeps until the interrupt thread signals. A 100 ms watchdog
  re-checks the ring only if an interrupt were lost. The status page counts how each completion
  was found:
  ```
  completions : N at once, N woken by interrupt, N by the lost-interrupt watchdog, N by spin (-s)
  ```
  "At once" means QEMU's builtin backend had already completed the request during the kick.
  In the final demo run ([`evidence/demo-run.log`](evidence/demo-run.log), scenes 1 and 5) every
  completion was woken by an interrupt or complete at once; 0 were found by the watchdog.
  `-s N` enables an optional bounded spin for latency-sensitive systems. If no interrupt can be
  attached, the driver logs it and polls every 1 ms instead.
- **Bounded failure.** A hung device costs at most `-t` ms. After that the driver exits and is
  restarted. A client waiting across a crash and restart retries for at most 3 s before it gets
  an error.

## Installation and driver options

| option | meaning |
|---|---|
| `-U uid[:gid]` | run as this user after initialisation; owner of the node |
| `-G uid` | this uid may also read telemetry and set limits (the guard) |
| `-F n` | fail-safe session quota while a monitor that used to poll is silent |
| `-V n` | oldest guard model version accepted (raise-only) |
| `-m mode` | node permissions (default `0660`) |
| `-s N` | spin up to N polls for a completion before sleeping (default 0) |
| `-t ms` | device timeout (default 5000) |
| `-P prio` | interrupt thread priority (default 63) |
| `-q N` | data requests in the device at once, 1 to 8 (default 1). Above 1 the last free slot is kept for a request more urgent than every request in flight ([docs/INFLIGHT.md](docs/INFLIGHT.md)) |
| `-I intx` | use the PCI interrupt line and do not try MSI-X (default `auto`: MSI-X where the device and libpci offer it) |
| `-i n` / `-p path` | n-th virtio-crypto device / path to register |
| `-M qemu-virt` | virtio-mmio windows of the QEMU `virt` machine (AArch64) |
| `-K` | require six AES-CBC known-answer checks before registering the device. [Checked pair mode](docs/ADMISSION.md) enables this on every restart. |

**System-wide installation:**
1. Copy `qcrypto-vcrypto.so` next to the other qcrypto plugins.
2. Add `vcrypto tags=<program names>` *above* the `*` line in the `qcrypto.conf` that libqcrypto
   reads. libqcrypto searches `_CS_CONFIG_PATH`. On a `mkqnximage` image that is
   `/proc/boot:/system/etc`, so `/etc/qcrypto.conf` is ignored until you run
   `setconf _CS_CONFIG_PATH /etc:/proc/boot:/system/etc` (checked on the x86_64 QEMU image).
3. Start the driver at boot, with one of:
   - **SLM**: [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml), tested on the target (scene 8).
   - **mkqnximage**: copy [`config/mkqnximage/opt_vcrypto`](config/mkqnximage/opt_vcrypto) to
     `<image dir>/local/opt_scripts/`, then build with
     `VCRYPTO_BUILD=<repo>/build/x86_64 mkqnximage ... --vcrypto=yes [--slm=yes]`.

     The option script is tested. A full image build with it has not been run, because
     mkqnximage does not run on the Windows-on-ARM development host.

## Repository layout

| path | what |
|---|---|
| `driver/` | `devc-vcrypto`:<br>- `virtio_pci.c`: virtio 1.x transports (modern PCI and virtio-mmio) and split virtqueue<br>- `vcrypto_hw.c`: virtio-crypto protocol, sessions, completion, shutdown<br>- `main.c`: resource manager, request validation, privileges, telemetry and limits |
| `plugin/qcrypto_vcrypto.c` | qcrypto plugin, with reconnect after a driver restart |
| `plugin/devcrypto_vcrypto.c` | backend plugin for QNX's `devcrypto` service: the device behind `/dev/crypto` |
| `include/vcrypto.h` | the devctl ABI between the driver and its clients |
| `tools/` | `vctest` (KAT, OpenSSL cross-check), `vcdemo` (qcrypto-only application), `vcota` (OTA use case), `vcsecoc` (SecOC-style messages between two ECUs), `vcguard` (learned guard), `vctop` (live view) |
| `tests/` | adversarial regression tests (`vcadv`, `vccombo`), the message fuzzer (`vcfuzz`), the abuse generator (`vcabuse`), the `/dev/crypto` tests (`vcdevcr`), the MSI-X matrix (`msix-guest.sh`, `msix-fault.c`), several requests in the device (`vcadv depth`, `vcbench rate`), the timing of the driver (`vcbench`), and offline checkers for the saved logs and the recorded session (`check-*.cjs`, Node.js only) |
| `config/` | SLM configuration and the mkqnximage option `--vcrypto` |
| `scripts/` | build/deploy loop, QEMU launchers, restart supervisor, the live demo (`live.sh`) with its recorder and picture generator (`cast.cjs`), the scripted demo and the regression around it (`demo.sh`, `regress.sh`), the run for several requests in the device (`inflight.sh`), the SecOC measurement series (`secoc-series.sh`), guard experiments |
| `codelab/` | [the codelab](codelab/qnx-virtio-crypto-driver/qnx-virtio-crypto-driver.md), in the Markdown format of the QNX codelabs repository |
| `docs/` | [SAFETY](docs/SAFETY.md), [AI](docs/AI.md), [MODEL_CARD](docs/MODEL_CARD.md), [AARCH64](docs/AARCH64.md), [PAIR](docs/PAIR.md), [ADMISSION](docs/ADMISSION.md), [RESILIENCE](docs/RESILIENCE.md), [STRATEGY](docs/STRATEGY.md), [HANG](docs/HANG.md), [MSIX](docs/MSIX.md), [INFLIGHT](docs/INFLIGHT.md), [SECOC](docs/SECOC.md), [DEVCRYPTO](docs/DEVCRYPTO.md), [LIVE](docs/LIVE.md), [DEMO](docs/DEMO.md) (video script), [DEVPOST](docs/DEVPOST.md) (submission text) |
| `evidence/` | logs of the demo, two-ECU, SecOC series (`secoc-series.log`), fuzz, AArch64, MSI-X, several-requests (`inflight-run.log`), `/dev/crypto` and vcguard runs that back the results above, and the recorded live session |
| `video/` | `live.js` renders the recorded live session as a video ([video/LIVE.md](video/LIVE.md)), `gallery.js` one frame of it as a picture. Also the earlier film and its renderer; [The missing 105](docs/DEMO.md) uses the ECU log and the [Arm serial recording](evidence/pair-run.cast). |

## Limitations

- **Test platform.**
  - Tested only under QEMU 11.1.0 (TCG), x86_64 and AArch64, with no physical virtio-crypto hardware.
  - QEMU deprecated its virtio-crypto device and the cryptodev backends in version 11.2
    ([QEMU: deprecated features](https://www.qemu.org/docs/master/about/deprecated.html#virtio-crypto-and-cryptodev-backends-since-11-2)),
    so the test setup needs QEMU 11.1 or earlier, or another implementation of the device. The
    device itself is defined in the virtio specification. The layers above the transport (the
    resource manager, quotas, restart and reclaim, the plugins, the checked installer) do not
    depend on QEMU.
  - The QEMU builtin backend offers AES-CBC only, so ECB/CTR/XTS are untested against a device.
  - AArch64 used a disk-less image, so SLM was not run there.
- **Driver design.**
  - One data request in the device at a time by default, served by a single dispatch thread.
    With `-q N` up to 8, still with one dispatch thread that copies every request; run on
    x86_64 with MSI-X only, and a device that completes out of order was not available
    ([docs/INFLIGHT.md](docs/INFLIGHT.md)).
  - One MSI-X vector serves both queues. MSI-X ran on x86_64 only (virtio-mmio has none). A
    device with a single vector and one without the capability were run with QEMU's own
    device, not with another device model ([docs/MSIX.md](docs/MSIX.md)).
  - Through `/dev/crypto` the driver sees one client, the `devcrypto` process, so quotas,
    telemetry and served priority are per client only on `/dev/vcrypto` and qcrypto.
  - Cipher service only: no hash, MAC or AEAD.
  - virtio-mmio windows come from `-M`, not from the device tree.
  - Stale-session reclaim assumes QEMU's dense session ids.
  - No `VIRTIO_F_ACCESS_PLATFORM`/SMMU yet.
  - The devctl commands use the generic `_DCMD_MISC` class.
- **Two-ECU demo (scene 10).**
  - Two QEMU guests on one laptop and UDP between them, not ECUs and not CAN.
  - The attacker reads the sender's record of the frames instead of sniffing a real bus.
  - The key is a file in each guest, copied there by the demo script: no HSM, no key handles.
  - The freshness counter is sent in full, kept only in memory and has no resynchronisation.
  - Run on x86_64 only (`vcsecoc` builds for AArch64 too).
  - The message rates of the measurement series are from emulated VMs on one host: the limit
    of the sender there, not a QNX or hardware figure ([docs/SECOC.md](docs/SECOC.md#limits)).
  - During an outage the receiver tries each frame against the device in turn; frames that
    arrive meanwhile can overflow its socket buffer (43 lost in the series, none accepted).
  - The scene depends on timing. On a host busy with other VMs, the restart after the 5 s
    outage can outlast the plugin's reconnect window, and a second frame is dropped. Or the
    faults come too late for the sender, and the script stops the run. Neither accepts a frame
    unchecked.
- **vcguard.**
  - Trained and evaluated on a small, self-made recording of this project's own clients and of
    attacks written for it.
  - A legitimate application missing from the training data can be limited.
  - A client that behaves exactly like a legitimate one is not detected.
  - Its measured blind spots are in [docs/AI.md](docs/AI.md).

## Roadmap (not built or tested yet)

1. **QNX Hypervisor guest.** The virtio-mmio transport already works on QEMU `virt`. Next: read
   the mmio slots and interrupts from the device tree, and test as a QNX Hypervisor guest.
2. **SMMU.** Use `smmuman` to restrict device DMA to the driver's buffers, and negotiate
   `VIRTIO_F_ACCESS_PLATFORM`.
3. **Multi-queue.** One data queue per CPU with its own MSI-X vector, several requests in
   flight, a thread pool in the resource manager.
4. **AEAD, hash and MAC.** AES-GCM, SHA-2 and AES-CMAC through the same plugin, so TLS can use
   the device and SecOC no longer has to compose its CMAC in the client. Needs a backend that
   offers them; QEMU's builtin one offers only AES-CBC.
5. **Key handles.** virtio-crypto sessions are created from raw keys, so the guest sees every
   key it uses. Keys that must stay inside an HSM need the session request to carry a key ID.
   That takes a spec extension or a vendor service in the hypervisor. Only
   `DCMD_VCRYPTO_SESSION_CREATE` would change.

## Licence

Apache-2.0, see [LICENSE](LICENSE). QNX, QNX SDP and the qcrypto library are © BlackBerry
Limited / QNX Software Systems and are not part of this repository.
