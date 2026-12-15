# Devpost submission text, long version

The short text for the form is [DEVPOST.md](DEVPOST.md). This long version keeps every detail.

The sections between the two lines are the text for the Devpost form. Notes for filling in the
form are at the end of this file.

---

## Tagline (one line)

A virtio-crypto driver for QNX 8.0 VMs. I made it exit 100 times during one update and a second device lie once: the install still matched byte for byte.

## What happened

During one update I made my crypto driver exit 100 times. Then I made a second crypto device
return a wrong result while reporting success. The installed image still matched the source,
byte for byte.

The setup: one QNX 8.0 Arm guest in QEMU with two virtio-crypto devices, and one installer process
decrypting a 4 MiB update. The driver for device A exited 100 times. Each time a new driver
started, and the same installer process (its PID never changed) reconnected and repeated only the
interrupted block. Then device B returned block 105 with one flipped bit and a success status.
The installer compared the block with its authenticated checksum, isolated B and had A compute
the block again. It read the whole staged file back before replacing the old image. The final
SHA-256 equals the source ([guest log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/resilience-recheck.log),
[how it works](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/RESILIENCE.md)).

What is real and what is injected: QNX OS 8.0 runs in QEMU, and both crypto devices are QEMU's
virtio-crypto devices backed by software crypto, not a hardware accelerator. The exits and the
flipped bit come from a test-only build of the driver. The update is random test data.

There are two layers. The driver and its qcrypto plugin serve unchanged qcrypto applications that
use AES-CBC or AES-ECB and are routed to the device in qcrypto.conf. After a driver restart such
an application reconnects and retries, but it cannot tell a wrong answer from the device. The checked installer is built on top: every block is checked
against an authenticated checksum, a second device steps in, and nothing is published until the
whole file is verified.

Is a second device worth it? I [compared four strategies](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/STRATEGY.md)
in nine scenarios (eight faults at different stages and a healthy baseline). No strategy installed a wrong image. An adaptive standby
(A first, B on failure, and back to a recovered A if B is wrong too) completed 8 of 9 cases with
single-device work in normal operation; running both devices on every chunk completed 7 of 9 at
twice the work, but is the only one that notices a faulty spare early. So with authenticated
checksums, the second device buys availability, not correctness. A startup self-test also
refuses a device with one flipped bit before it registers.

A second example: two QNX guests act as two ECUs and exchange authenticated speed and brake
messages. Two genuine messages said 105 km/h. The receiver verified the first at counter 32. At
counter 84 its crypto driver was offline, so it discarded a reading it could not verify instead
of trusting it. Scored against the sender's own record, in each of three runs it accepted 299 of
300 genuine messages and rejected all five test attacks
([receiver log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/ecu-run.log),
[re-check](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/ecu-recheck.log)).

## The problem

Cars now run several operating systems as virtual machines on one chip. The crypto engine
belongs to the host, but the guests need it too: for signed and encrypted updates, for secure
messages, for TLS. The standard way to pass a crypto engine into a VM is the virtio-crypto
device (OASIS virtio specification). The QNX SDP 8.0 has no driver for it
(checked 10 Dec 2026). And a crypto driver is a risk of its own: in a monolithic kernel, a
crashing driver takes the whole system down.

## What I built

- **`devc-vcrypto`**, a QNX 8.0 driver for virtio-crypto, on x86_64 (PCI) and AArch64
  (virtio-mmio). It runs as an ordinary user-space process and publishes `/dev/vcrypto`.
- **`qcrypto-vcrypto.so`**, a plugin for QNX's own crypto library, qcrypto. Unchanged
  applications get AES from the device; one line in `qcrypto.conf` decides which programs use
  it (an application that asks for no tag is matched by its program name).
- **`devcrypto-vcrypto.so`**, a backend plugin for QNX's `devcrypto` service. It puts the same
  device behind `/dev/crypto`, so cryptodev programs and stock OpenSSL use it without knowing
  the driver: `openssl enc -engine devcrypto` encrypted 3 MiB in 769 device requests, identical
  to software. The plugin owns no hardware. It is a client of the driver, stacked on QNX's own
  software plugin so that no algorithm is lost.
- **MSI-X, with the interrupt line as a tested fallback.** Two vectors from `pci-server`: one
  wakes the priority-63 completion thread, the other a priority-10 thread for configuration
  changes. The driver reads back what the device accepted; a refused vector means a clean
  restart on the interrupt line. 36 checks in nine cases, four of them with injected faults,
  and 23 more on a device with one vector and on one without MSI-X.
- **Several requests in the device, if you ask for it (`-q`).** By default one data request
  is in the device at a time, the smallest wait for an urgent client. `devc-vcrypto -q 4`
  keeps up to four: the client stays reply-blocked in QNX message passing
  (`_RESMGR_NOREPLY`), the interrupt thread wakes the dispatch thread with a pulse at the
  priority of the most urgent client waiting, and the last free slot is kept for a more
  urgent client. Four clients got +33 % requests/s at 64 KiB and +51 % at 4 KiB. At `-q 4`
  and `-q 8`, 2,400 results matched OpenSSL while clients were killed, sessions destroyed
  and descriptors closed with requests in the device, and completions on the wrong MSI-X
  vector were all found by the watchdog. The cost is written down: an urgent client can now
  wait behind more requests ([how it works](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/INFLIGHT.md)).
- **A live view, `vctop`.** One read-only `devctl` four times a second shows the device, how
  each completion was found, and every client with the priority it sent at and the priority it
  was served at. A recorded two-minute session with two driver crashes is in the repository,
  with a script that checks it.
- **Recovery.** The default plugin keeps a local key copy and CBC state to recreate a session.
  The Arm supervisor changes device index when its child exits. The test stops the driver at
  progress milestones during simulated flash writes. QNX SLM runs in a separate experiment
  with 150 successful round trips. Longer outages can still cause an application error.
- **Provider selection.** During a cold start I requested the tag `hw` and got OpenSSL.
  With `VCRYPTO_REQUIRE_DEVICE=1` the demo clients now check the actual AES provider on the
  selected context. A different provider stops the installation before the output is opened.
  SHA-256 and HMAC still run in software.
- **A real use case, `vcota`.** An OTA update image is authenticated (HMAC-SHA256), decrypted
  on the device and installed atomically, while the driver is killed twice. The installed image
  is bit-exact. A tampered image is rejected before anything is decrypted.
- **A visible use case: two ECUs, one bus (`vcsecoc`).** Two QNX guests, each with its own
  virtio-crypto device, exchange SecOC-style speed and brake frames over a UDP link between
  them. Each frame carries an AES-CMAC that the ECU computes on its own device; the device only
  does AES-CBC, so CMAC (RFC 4493) is composed from it in the client, with no driver change. An
  attacker on the bus without the key forges a frame, uses its own key, flips a bit and replays
  an old frame: all are rejected. The drivers on both ECUs are killed while frames flow, and
  the receiver's is kept down for 5 s: 299/300 genuine frames accepted, 1 dropped while the
  device was gone (fail closed, never accepted unchecked), 0 wrong verdicts, scored against the
  sender's own record. A demo, not an AUTOSAR SecOC implementation; the key is a file in each
  guest.
- **A SecOC measurement series.** The same two ECUs in 11 runs, recorded in one go and checked
  offline. Six send rates with 2,000 frames each: every frame accepted, up to 722 frames/s,
  which is the sender's limit in this emulated VM. An attack campaign of 2,000 frames in six
  kinds flips each of the 192 bits of a frame at least four times: all rejected. Eight driver
  crashes and a 5 s outage with 500 attack frames: no frame accepted unchecked. Under load, a
  receiver at priority 30 is verified in 1.1 ms (median) instead of 5.6 ms at priority 10.
  26,956 genuine frames accepted and 0 wrong verdicts in all runs.
- **Untrusted clients.** Every client request is validated: 86 hostile-client checks and 1,000,000
  fuzzed messages with 0 crashes, 0 hangs and 0 leaked device sessions.
- **Optional: a learned guard that can only take privileges away** (`vcguard`, see below).

**Tested, and not tested.** Everything runs on QNX OS 8.0 in QEMU (x86_64 and AArch64), against
QEMU's virtio-crypto device. It is a working building block, not a production automotive
service: no physical hardware, no hypervisor such as the QNX Hypervisor, AES-CBC only (the QEMU
backend's algorithm; no AES-GCM yet), no SMMU confinement of device DMA after a hard crash. Timing
is published only for this driver, measured in an emulated VM; nothing measures QNX itself
(QNX non-commercial licence).

## For judges: where to find the evidence

Repository: https://github.com/flip18731/qnx-virtio-crypto. The scene numbers refer to
[`scripts/demo.sh`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/scripts/demo.sh); the full output of one run of scenes 1 to 9 and 11 with the final build is in
[evidence/demo-run-msix.log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/demo-run-msix.log), and `node tests/check-demo.cjs` checks it
(the first run, from before MSI-X: [evidence/demo-run.log](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/demo-run.log)). Code tour with file and function names:
[README](https://github.com/flip18731/qnx-virtio-crypto#code-tour).

| What you want to check | Where | Time needed |
|---|---|---|
| Did two devices really process the update? | [Serial output](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/pair-run.log) and `node tests/check-pair.cjs` from the repository root | 1 min |
| See the driver work | One terminal session of two minutes, recorded and replayed in the README: three ways in, priorities, two driver crashes, the guard. [`docs/LIVE.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/LIVE.md) explains every line; `node tests/check-live.cjs` checks the recording | 2 min |
| It runs on QNX 8.0 and finds the device | Scene 1 in the recorded demo log | 1 min |
| Correct crypto | NIST SP 800-38A vectors and 75 random requests == OpenSSL: scene 2 | 1 min |
| Unchanged apps use it through qcrypto | 12/12 hw == sw checks, one line in `qcrypto.conf`: scene 3 | 1 min |
| Stock OpenSSL uses it through `/dev/crypto` | 16/16 checks with the cryptodev ioctls only; `openssl enc -engine devcrypto`: 3 MiB in 769 device requests, identical to software: scene 11, [`docs/DEVCRYPTO.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/DEVCRYPTO.md), `node tests/check-devcrypto.cjs` | 2 min |
| Survives driver crashes | `SIGSEGV` and `SIGKILL` under load, 200/200 correct: scene 4; OTA install across two crashes, same SHA-256: scene 7 | 2 min |
| Real-time behaviour | Completions woken by interrupt (counters on the status page); priority inheritance measured: a client at priority 30 is served by a driver thread at 30, one at 7 at 7: scene 5 | 1 min |
| MSI-X, and what happens when it fails | Two vectors on two threads; 36/36 checks in nine cases, four with injected faults, and 23/23 on a device with one vector and on one without MSI-X ([`evidence/msix-variants.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/msix-variants.log)): [`evidence/msix-run.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/msix-run.log), [`docs/MSIX.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/MSIX.md), `node tests/check-msix.cjs` | 2 min |
| Several requests in the device (`-q`) | [`evidence/inflight-run.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/inflight-run.log), checked by `node tests/check-inflight.cjs`; [how it works](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/INFLIGHT.md) | 3 min |
| Client input checks | 86 adversarial checks and 1,000,000 fuzzed messages in scene 6, [`evidence/fuzz-run.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/fuzz-run.log) | 2 min |
| Secured messages between two ECUs | Two QEMU guests: 299/300 genuine frames accepted, 1 dropped while the device was down (fail closed), 5/5 attacks rejected, 0 wrong verdicts while the drivers on both ECUs are killed (3 logged runs); CMAC matches the RFC 4493 vectors and OpenSSL: [`evidence/ecu-run.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/ecu-run.log), [`scripts/demo-ecu.sh`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/scripts/demo-ecu.sh) | 2 min |
| SecOC measurement series | 11 runs: 26,956 genuine frames accepted, 2,496/2,496 attack frames rejected (all 192 bit positions), 0 wrong verdicts, also across 8 driver crashes and a 5 s outage; priority 30 under load 1.1 ms instead of 5.6 ms: [`docs/SECOC.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/SECOC.md), [`evidence/secoc-series.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/secoc-series.log), checked by `node tests/check-secoc.cjs` | 3 min |
| Production start-up | QNX SLM starts, monitors and restarts it: [`config/slm-vcrypto.xml`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/config/slm-vcrypto.xml), scene 8; mkqnximage option `--vcrypto=yes` (option script tested; a full image build with it was not run) | 3 min |
| Runs on AArch64 too | [`evidence/aarch64-run.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/aarch64-run.log), [`docs/AARCH64.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/AARCH64.md) | 2 min |
| Failure analysis | [`docs/SAFETY.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/SAFETY.md) lists 57 failure modes. Of these, 47 have automated tests or recorded runs. | 5 min |
| The optional learned guard | Abuse inside the quotas contained, no normal process limited; a new client during hoarding: 2 failed tests without the guard, 0 with it: [`docs/AI.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/AI.md), [`evidence/vcguard/`](https://github.com/flip18731/qnx-virtio-crypto/tree/main/evidence/vcguard) | 5 min |
| Code | About 11 700 lines of C, `-Wall -Wextra -Wshadow` without warnings ([`evidence/build.log`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/evidence/build.log)), Apache-2.0 | 10 min |
| Build it yourself | README "Quick start": `scripts/dev.sh build`, `deploy`, `scripts/demo.sh` | 15 min |
| Learn it step by step | [Codelab](https://github.com/flip18731/qnx-virtio-crypto/blob/main/codelab/qnx-virtio-crypto-driver/qnx-virtio-crypto-driver.md): from an empty folder to the driver running, then through libpci, DMA, virtqueue, interrupt thread (MSI-X or the line), resource manager, least privilege, a deliberate crash, the live view and `/dev/crypto`; every output is from a real run | 100 min |

## Why QNX makes this possible

1. **A driver is an ordinary process.** When it crashes, QNX reclaims its memory, pci-server
   releases its device, and SLM starts a fresh one, which resets the device. Applications see one
   reconnect, not a system reset. This is process-level isolation; confining a device DMA still
   pending at a hard crash needs the SMMU (roadmap).
2. **Message passing is the only link.** Applications and driver share no memory. The driver's
   thread runs at the priority of the client it serves (priority inheritance; measured in
   scene 5).
3. **Resource managers know when a client dies.** Device sessions live in the client's
   open-file control block; when the client dies, the driver frees them.
4. **Least privilege for drivers.** After start-up the driver keeps one process ability
   (`procmgr_ability`: interrupts) and locks everything else away, including port I/O; the thread
   that parses client messages has no I/O privilege. Started with `-U uid:gid` as in the demo and
   the SLM configuration, it also stops being root.
5. **QNX's own crypto interfaces.** Applications keep using qcrypto; `qcrypto.conf` routes each
   program to the device or to software, without code changes. Software that uses the cryptodev
   API reaches the same device through QNX's `devcrypto` service.

## Category fit

- **Low-level Software: a device driver.** QNX OS 8.0's Driver Development Kits cover character
  I/O and UART, I2C, SPI, HID, touch, network, CAN and Screen. There is no DDK class for virtio
  or crypto devices, so the driver is built on the documented driver building blocks of
  QNX SDP 8.0: `libpci`/`pci-server` (with its MSI-X capability module), the resource-manager
  framework, and the kernel's interrupt (`InterruptAttachThread`, `InterruptWait`) and
  physical-memory APIs
  (`mmap(MAP_PHYS)`, `mem_offset64`). The organisers confirmed on the hackathon forum that a
  driver built this way fits Low-level Software ([forum thread](https://qnx.devpost.com/forum_topics/45999-does-a-driver-built-on-the-resource-manager-framework-without-a-ddk-library-fit-low-level-software)).
- **Why not only a devcrypto plugin?** QNX 8.0 also has `devcrypto` (`/dev/crypto`) with a
  plugin API for hardware backends. A plugin that drove the device itself would put the device,
  the interrupt thread and the I/O privileges into the `devcrypto` process, and every client
  would look the same to it. Here the driver is a resource manager of its own: it runs in its
  own process with one ability, a device fault restarts only the driver, and it keeps
  per-client state (sessions, limits, telemetry). Two thin plugins sit on top: one for qcrypto,
  the API QNX applications already use, and one for `devcrypto`, so that `/dev/crypto` programs
  get the same device.
- **Best use of QNX-specific technologies:** message passing with priority inheritance, a
  resource manager with a custom OCB, microkernel fault isolation, `procmgr_ability`,
  `SCHED_FIFO` interrupt service threads on MSI-X vectors from `pci-server`, System Launch and
  Monitor, a `mkqnximage` option, qcrypto routing, a `devcrypto` backend plugin, `slog2`.

## Why it matters

- **Consolidated vehicle computers.** QNX guests need crypto for OTA updates (UN R156 asks that
  the authenticity and integrity of updates be protected), for message authentication such as SecOC and for TLS. A standard
  virtio device lets them use the host's engine without hypervisor-specific code (in these tests the
  engine is QEMU's software backend). Today the
  driver offers AES-CBC. That is enough for SecOC-style message authentication: scene 10 builds
  AES-CMAC from it in the client. TLS needs AES-GCM, which is next on the roadmap.
- **Crash isolation.** A fault in the crypto driver costs one process restart, not an ECU
  reset. The demo shows this under load.
- **Development and CI.** Teams running QNX in QEMU/KVM get the same crypto path as on the
  target.
- **Reusable engineering evidence.** The failure-mode table is the kind of material an
  ISO/SAE 21434 cybersecurity process starts from. It is not a certified safety case.

## How I built it

QNX SDP 8.0 and `qcc`, QEMU with its built-in virtio-crypto backend.

- **Driver:**
  - [`driver/virtio_pci.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/virtio_pci.c): `virtio_pci_find` with libpci and the virtio capability walk;
    `virtio_mmio_find` for AArch64; `dma_alloc` with `mmap(MAP_PHYS)` + `mem_offset64`; split
    virtqueues; `virtio_pci_msix_on` gets two MSI-X vectors through libpci's capability module,
    and the driver reads back what the device accepted.
  - [`driver/vcrypto_hw.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/vcrypto_hw.c): `irq_thread`, an interrupt service thread (`InterruptAttachThread`/`InterruptWait`) at
    `SCHED_FIFO`; `cfg_thread` for configuration changes at priority 10; `submit_and_wait`;
    `vcrypto_hw_reclaim` after a crash.
  - [`driver/main.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/driver/main.c): the resource manager with a custom OCB; `devctl_checked` and
    `devctl_handler` validate every request and answer with `MsgReplyv`; `drop_privileges`
    uses `procmgr_ability`.
- **Plugin** ([`plugin/qcrypto_vcrypto.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/plugin/qcrypto_vcrypto.c)): the qcrypto plugin API (`plugin_init`,
  `register_algorithm`, cipher ops). One `devctlv()` per request in `dev_cipher`, and
  `reconnect` after a driver restart.
- **`/dev/crypto` backend** ([`plugin/devcrypto_vcrypto.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/plugin/devcrypto_vcrypto.c)): `plugin_init` loads QNX's
  `devcr-openssl.so` underneath and registers the device's algorithms on top; `pool_get` maps
  any number of `/dev/crypto` sessions onto 16 device sessions; `request` repairs a session
  after a driver restart; `cmac_update` and `cmac_final` build AES-CMAC from the device's
  AES-CBC.
- **Live view** ([`tools/vctop.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tools/vctop.c)): `snapshot` sends one read-only `DCMD_VCRYPTO_WATCH`;
  `analyse` compares two snapshots and reports what changed (a new driver process, a limited
  client).
- **Tests:** known-answer tests and cross-checks against OpenSSL; 86 adversarial checks
  ([`tests/adv.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tests/adv.c), [`tests/combo.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tests/combo.c)); a message fuzzer with an OpenSSL oracle
  ([`tests/fuzz.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tests/fuzz.c)); MSI-X faults injected with linker wrappers in a separate test binary
  ([`tests/msix-fault.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tests/msix-fault.c)); a scripted demo (scenes 1 to 9 and 11) whose full output is
  committed; offline checkers (`tests/check-*.cjs`) that re-check the committed logs.
- **Two-ECU demo** ([`tools/vcsecoc.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tools/vcsecoc.c)): `cmac_open`/`cmac` compose AES-CMAC
  from the device's AES-CBC through qcrypto; `verify_frame` checks the MAC first, then the
  freshness counter. [`scripts/start-ecu-pair.ps1`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/scripts/start-ecu-pair.ps1) boots two guests
  linked by a QEMU `dgram` netdev.
- **Deployment:** an SLM configuration and a mkqnximage option.

## The optional learned guard (How AI is used)

Quotas stop a client from taking too much, but not abuse within the quotas, such as four
processes that together hold every device session. `vcguard` learns normal use of
`/dev/vcrypto` from per-client counters the driver exports, and asks the driver to tighten
the limits of one client that stops looking normal. **The driver never loosens a limit**, and
floors keep every client working; so a wrong or compromised model can make the service stricter
for one client, never weaker. The model is trained on the QNX target in plain C, sealed with
`vcota`, installed through the device it protects, and refused if it misses three canary
attacks or is older than the installed one. Live on QNX, with four processes hoarding the device, a new client fails its known-answer test without the guard (2 failed) and passes with it (0 failed). No normal process was limited, except in the test that deliberately leaves a legitimate application out of training.

It is not better than simple rules across the board, and a client that behaves like a
legitimate application is not detected. All numbers, baselines and blind spots:
[`docs/AI.md`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/AI.md).

Claude and Codex assisted with development, review, test automation, documentation and the
demo. The video replays one recorded terminal session from the QEMU guest, unedited and at its
own speed, with captions; the numbers on its cards are read from the committed logs. The
optional offline viewer uses an AI-generated instrument illustration. The guest experiments
ran in QEMU. The log checks, rendering and browser tests run on the host.

## Challenges

- **A combine-message bug.** QNX can pack several I/O messages into one. A crafted message made
  the driver read and write past its receive buffer. The adversarial tests found it; the
  driver now rejects such requests, and [`tests/combo.c`](https://github.com/flip18731/qnx-virtio-crypto/blob/main/tests/combo.c) keeps it fixed.
- **A lost interrupt that never came back.** I replaced polling with interrupt-driven
  completions and made the driver count how each completion is found. Under load the count
  showed it: after one request completed between reading the ISR register and unmasking the
  interrupt, the line stayed high and every later completion was found by the 100 ms watchdog.
  The interrupt thread now reads the register again after unmasking, and the status page in
  the final runs shows 0 completions found by the watchdog.
- **Bus mastering stayed on.** The orderly shutdown is supposed to turn off the device's bus
  mastering. A review of the privilege model made me log the result, and the log showed it had
  never worked when the driver runs in the background: `procmgr_daemon()` had closed libpci's
  connection to pci-server. The device reset still stopped its DMA, but the claim in my docs was
  wrong until the fix (`PROCMGR_DAEMON_NOCLOSE`); now slog2 shows `bus mastering off`.
- **MSI-X that was never tried.** libpci finds its MSI-X capability module through
  `PCI_CAP_MODULE_DIR`. A driver started from an ssh shell or a script may not have that
  variable. libpci then reports that there is no module, the driver stays on the interrupt
  line, and everything still works, so it is easy to miss. The driver now looks in the usual
  places itself, the status page says which interrupt is in use, and one test case starts it
  with an empty module directory.
- **Crashes leave state in the device.** After `SIGKILL` no clean-up code runs, so device
  sessions leak. The new instance now reclaims them at start-up.
- **Recovery without losing data.** The plugin must retry a request after a restart without
  corrupting the CBC chain. It works because a failed request changes neither the IV nor the
  output buffer.
- **The guard first punished a victim.** In its first live test the guard limited a normal
  client that hoarders had starved. The driver now tells "your quota" apart from "device
  full".

## Accomplishments

- One installer process survived 100 driver exits and one wrong device answer in a single 4 MiB
  update; the installed image matched the source.
- Four recovery strategies compared in nine scenarios (eight faults, one healthy baseline), each checked by an offline script.
- A complete path from an unchanged qcrypto application to a virtual crypto device on QNX 8.0,
  on two architectures.
- Stock OpenSSL encrypting on the device through QNX's `/dev/crypto`, with nothing in OpenSSL
  changed and no extra privilege for the driver.
- A recorded two-minute session in which the driver is killed twice under load: a qcrypto client
  and a `/dev/crypto` client both finish with 0 failed operations.
- A 6 MiB installation recovered across two driver stops using two virtual devices.
- Two ECUs exchanging authenticated frames, with every attack rejected while both drivers are
  killed, and a measurement series of 27,000 frames and 2,500 attack frames with 0 wrong
  verdicts.
- 1 000 000 fuzzed messages without a crash, hang, leak or wrong result.
- A written failure-mode analysis that says for each row whether a test or a review covers it.

## What I learned

How QNX's microkernel design changes driver work: a driver is just a process, so a crash is an
event you can design for and test, not a system failure. Message passing gives clean trust
boundaries, and priority inheritance comes with it.

## Limits worth knowing

Tested only in QEMU 11.1.0 (software emulation), not on hardware. QEMU deprecated its
virtio-crypto device in version 11.2, so the test setup needs 11.1 or earlier, or another
implementation of the device. The device is defined in the virtio specification. The layers
above the transport (resource manager, quotas, restart and reclaim, the plugins, the checked
installer) do not depend on QEMU. Restart gaps were 635 and 457 ms in the recorded run and up to
1.3 s in reruns on a busier host. The two-device update strategies refuse to start when one
device is missing at start, by design.

## What's next

1. Test as a QNX Hypervisor guest, with virtio-mmio slots read from the device tree (the
   transport itself is done). Untested today.
2. AES-GCM, SHA-2/HMAC and AES-CMAC on the device, so TLS can use it and SecOC no longer
   composes its MAC in the client. Needs a backend that offers them.
3. SMMU (`smmuman`) to confine device DMA on real hardware.
4. Several data queues, each with its own MSI-X vector, on top of the requests in flight
   that `-q` already keeps in one queue.
5. Key handles: virtio-crypto sends raw keys to the device today. Keys that never leave an HSM
   need a spec extension or a vendor service.

## Built with

C, QNX SDP 8.0, QNX OS 8.0, qcrypto, libpci, resource manager framework, SLM, mkqnximage,
on-device machine learning (autoencoder, Mahalanobis), QEMU, virtio-crypto, OpenSSL
(software provider and test oracle), Node.js.

---

## Notes for the submission form (not part of the text)

- Category: **Low-level Software**.
- Bonus prizes: the project can win one bonus prize. For Best Codelab the organisers ask for a
  pull request to github.com/qnx/codelabs (forum answer:
  https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0).
  Enter the URL of that pull request in the Best Codelab/Tutorial field. The same file is in this
  repository: codelab/qnx-virtio-crypto-driver/qnx-virtio-crypto-driver.md. Best use of
  QNX-specific Technologies needs no extra field.
- Video: the live cut, `video/out/vcrypto-live.mp4` (2:38, no sound; how to build it and a text
  for an optional voice are in video/LIVE.md). It opens with the 100-exit experiment in lines of
  the guest log, then shows one recorded terminal session at its own speed: an ordinary process,
  three ways in, priority inheritance, two driver crashes, the guard, the totals. The earlier
  cuts (The missing 105, 1 minute 50 seconds, which opens with the ECU story, and
  `vcrypto-demo.mp4`, 2:57) predate MSI-X, `/dev/crypto` and the live view. If you submit one of
  them instead, change the sentence about the video in "How AI is used" back.
- Lead the gallery with the stress result (installer PID, 100 recoveries, ISOLATE/REPAIR of block
  105, the two equal SHA-256 lines), then the live view with the four limited processes
  (`docs/img/gallery-3-live.png`, built by `node video/gallery.js`), then the strategy table,
  then the two 105 km/h records.
- Timing: only measurements of this driver (`evidence/bench-run.log`), never of QNX itself
  and no comparison with QNX's software crypto (licence s. 4.6(i); the organisers' forum answer:
  https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0).
