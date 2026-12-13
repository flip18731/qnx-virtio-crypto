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
| 5 | Two ECUs: attacks rejected while both drivers crash, scored against the sender's own record | [`evidence/ecu-run.log`](evidence/ecu-run.log), [below](#also-two-ecus-on-one-bus) | 1 min |
| 6 | An unchanged qcrypto application installs an update while the driver is killed twice: same SHA-256, a tampered copy rejected | [`evidence/demo-run.log`](evidence/demo-run.log), scene 7 | 1 min |
| 7 | Two virtual devices behind one `/dev/vcrypto`: the supervisor switches A → B → A during a 6 MiB update, the byte counters add up to the ciphertext | [docs/PAIR.md](docs/PAIR.md); `node tests/check-pair.cjs` | 1 min |
| 8 | 1,000,000 hostile messages: 0 crashes, 0 hangs, 0 leaked device sessions | [`evidence/fuzz-run.log`](evidence/fuzz-run.log) | 30 s |
| 9 | The code behind it: interrupt thread, reconnect after a restart, the block check | [Code tour](#code-tour) | 1 min |
| 10 | What is not tested | [Limitations](#limitations) | 30 s |

The `node tests/check-*.cjs` scripts need only Node.js 20+, no QNX SDK. They check that the saved
logs are complete and consistent; re-running the experiments needs QNX and QEMU.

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
virtio-crypto device, and I found no public driver for it on QNX OS 8.0 (checked 10 Dec 2026). A crypto driver is also a risk: if
it crashes inside a monolithic kernel, the whole system goes down.

**The result.**
- `devc-vcrypto`, a QNX 8.0 driver for virtio-crypto, on **x86_64 (PCI)** and **AArch64 (virtio-mmio)**.
- **Unchanged applications** use it: a plugin connects it to QNX's own crypto library
  (qcrypto), and one line in `qcrypto.conf` moves a program onto the device. (An application
  that asks qcrypto for no tag is matched by its program name.)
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
  verdicts (scene 10).
- **Clients are untrusted**: 86 hostile-client checks and 1,000,000 fuzzed messages, with no crash.

**How.** A user-space resource manager (`/dev/vcrypto`) built from the QNX SDP 8.0 driver
building blocks: libpci, DMA memory, split virtqueues, an interrupt thread, QNX message passing.

**Tested, and not tested.** Everything here runs on QNX OS 8.0 in QEMU (x86_64 and AArch64).
It is a working building block, not a production automotive service:
- tested against QEMU's virtio-crypto device (builtin backend), not on physical hardware and
  not under a hypervisor such as the QNX Hypervisor;
- AES-CBC only, because that is what the QEMU backend offers; no AES-GCM or other AEAD yet;
- no SMMU confinement of device DMA after a hard driver crash (see [docs/SAFETY.md](docs/SAFETY.md), D7);
- legacy INTx interrupts, one request in flight per device;
- timing is published only for this driver, measured in an emulated VM (see
  [Real-time behaviour](#real-time-behaviour)); nothing measures QNX itself or compares it with
  other software (QNX non-commercial licence, s. 4.6(i)).

## At a glance

| | Result | Evidence |
|---|---|---|
| Correct crypto | NIST SP 800-38A vectors pass; 75/75 random requests byte-identical to OpenSSL | [`evidence/demo-run.log`](evidence/demo-run.log) scene 2 |
| Unchanged applications | 12/12 qcrypto checks, hw output == `qcrypto-openssl-3.so` | scene 3 |
| Survives driver crashes | `SIGSEGV` + `SIGKILL` under load: 200/200 round trips correct | scene 4 |
| Real-time behaviour | Completions are woken by interrupt (the status page counts how each was found); priority inheritance measured: a client at priority 30 is served by a driver thread at 30, one at 7 at 7 | scene 5 (`vcadv prio`) |
| Real use case | OTA image authenticated, decrypted on the device, installed across two driver crashes; same SHA-256; tampered copy rejected, nothing written | scene 7 |
| Secured messages, two ECUs | Two QEMU guests on a UDP link: 299/300 genuine frames accepted and 1 dropped (fail closed) while the drivers on both ECUs are killed and the receiver's is down for 5 s; 5/5 attacks rejected (forged, wrong key, bit flip, replay, forged while the driver is down); 0 wrong verdicts, scored against the sender's own record. Same result in 3 of 3 logged runs. AES-CMAC on the device matches the RFC 4493 vectors and OpenSSL (1000/1000) | [`evidence/ecu-run.log`](evidence/ecu-run.log), scene 10 |
| Production start-up | QNX SLM starts, restarts (150/150 correct) and stops the driver | scene 8, [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml) |
| Hostile clients | 86 adversarial checks; 1 000 000 fuzzed messages: 0 crashes, 0 hangs, 0 leaked device sessions, all oracle checks correct | scene 6, [`evidence/fuzz-run.log`](evidence/fuzz-run.log) |
| Two architectures | Same source on aarch64le (QEMU `virt`) over a new virtio-mmio transport | [`evidence/aarch64-run.log`](evidence/aarch64-run.log), [docs/AARCH64.md](docs/AARCH64.md) |
| Optional learned guard | Contains abuse that stays inside the quotas (churn, hoarding, id probing, descriptor abuse, priority abuse); no normal process limited. A new client during hoarding: 2 failed known-answer tests without it, 0 with it. Only a little better than simple rules plus a z-score combined | [docs/AI.md](docs/AI.md), [`evidence/vcguard/`](evidence/vcguard/) |
| Device switching and provider selection | Two virtual devices in one Arm guest, optional strict AES provider selection, a full previous installation preserved on failure and 250 successful round trips in a separate concurrent test | [docs/PAIR.md](docs/PAIR.md) |
| Designed failure behaviour | Of 47 failure modes, 37 have automated tests or recorded runs. The table identifies the remaining reviews, manual test and open limits. | [docs/SAFETY.md](docs/SAFETY.md) |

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
- **Why not a devcrypto plugin?** QNX 8.0 also has `devcrypto`, a `/dev/crypto` service with a
  plugin API for software or hardware backends
  ([docs](https://qnx.com/developers/docs/8.0/com.qnx.doc.qnxos.devcrypto/topic/manual/devcrypto_intro.html)).
  I chose a separate resource manager plus a qcrypto plugin for three reasons: the driver runs in
  its own process with its own abilities, so a device fault restarts only the driver; qcrypto is
  the API QNX applications already use, with per-program routing in `qcrypto.conf`; and the
  driver can keep per-client state (sessions, limits, telemetry). A devcrypto backend that
  forwards to `/dev/vcrypto` would make the device usable through both APIs; it is on the
  roadmap and not built.
- **QNX-specific technologies** (bonus): message passing with priority inheritance, a resource
  manager with a custom OCB, microkernel fault isolation, `procmgr_ability`, a `SCHED_FIFO`
  interrupt thread, System Launch and Monitor, a `mkqnximage` option, qcrypto routing, `slog2`.

## Judging criteria and where to find the evidence

| Criterion | What to look at |
|---|---|
| **Technological implementation** | <ul><li>A complete driver: virtio 1.x modern PCI and virtio-mmio transports, split virtqueues, DMA bounce buffer, interrupt thread, session management, start-up reclaim after a crash.</li><li>A qcrypto plugin with transparent reconnect.</li><li>86 adversarial checks and a 1 000 000-message fuzzer with an OpenSSL oracle.</li><li>Evidence: [`evidence/`](evidence/), [code tour](#code-tour).</li></ul> |
| **Design** | <ul><li>For the integrator: one config line, a plain-text status page (`cat /dev/vcrypto`), an SLM configuration and a `mkqnximage` option.</li><li>A strict process boundary: the plugin and the driver share no memory, only messages. Clients are untrusted.</li><li>Failure behaviour is written down with the test or review that covers it ([docs/SAFETY.md](docs/SAFETY.md)).</li></ul> |
| **Potential impact** | See [Why it matters](#why-it-matters). In short: QNX guests in consolidated vehicle computers and in virtualised development and CI can use the host's crypto engine through a standard device, with no application changes (in these tests the engine is QEMU's software backend). A driver crash does not take the system down. Scene 10 shows it as a use case: two ECUs exchange authenticated frames, attacks are rejected, and both drivers are killed without a wrong verdict. |
| **Innovation & AI creativity** | <ul><li>I found no public virtio-crypto driver for QNX (checked 10 Dec 2026).</li><li>An optional learned guard, `vcguard`, trained *on the QNX target* in plain C from normal traffic only. It can only *tighten* a misbehaving client's limits, through the driver; its model is sealed with the project's OTA tool and installed through the device it protects. Its limits are measured and published ([docs/AI.md](docs/AI.md)).</li></ul> |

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
  into a VM, and Linux guests have had a driver for years. QNX 8.0 guests had none.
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
 app (qcrypto API, unchanged)          app tagged "sw"
        │ qcrypto_cipher_request("aes-256-cbc", tag "hw")
        ▼                                     ▼
 libqcrypto ── qcrypto.conf: vcrypto tags=hw ─┴─ openssl-3 tags=*
        │
 qcrypto-vcrypto.so  (plugin, in the app's process)
        │ devctlv(DCMD_VCRYPTO_CIPHER)  ◄── QNX message passing, the only link
        ▼
 devc-vcrypto  (resource manager, own process, uid 100, minimal abilities, /dev/vcrypto 0660)
        │ split virtqueues, DMA bounce buffer, interrupt thread          ▲ per-client telemetry,
        ▼                                                                │ tighten-only limits
 virtio-crypto device: PCI on x86_64, virtio-mmio on AArch64        vcguard (uid 101, optional)
```

## Design decisions

| Decision | Why | Cost |
|---|---|---|
| Driver in its own process, plugin talks to it only by messages | A driver fault cannot corrupt an application, and the driver can be restarted under load (scenes 4, 7, 8) | One message round trip per request |
| Bounce buffer instead of mapping client memory for DMA | The device never sees application memory; keys and data are wiped after each request | One copy per request |
| One request in flight per device | Simple, easy-to-check ordering of requests and session state. A deliberate simplification: CBC needs ordering only within one session, not across all of them | No parallelism inside the device (roadmap: multi-queue) |
| Exit on device timeout instead of recovering in place | After a timeout the ring state is unknown; a fresh instance resets the device | A restart, which the plugin hides from applications |
| The learned guard can only tighten, through the driver | A wrong or compromised model can make the service stricter for one client, never weaker | False positives are sticky until the process exits |

## Code tour

| File | Function | What to look for |
|---|---|---|
| [`driver/virtio_pci.c`](driver/virtio_pci.c) | `virtio_pci_find` | `pci_device_find`, `pci_device_attach(EXCLUSIVE_OWNER)`, the walk of the virtio vendor capabilities, BAR mapping |
| | `virtio_mmio_find` | the same device on AArch64 without PCI |
| | `dma_alloc` | `mmap(MAP_PHYS\|MAP_ANON)` + `mem_offset64`, uncached on non-x86 |
| | `vq_submit`, `vq_poll_used` | the split virtqueue, with memory barriers |
| [`driver/vcrypto_hw.c`](driver/vcrypto_hw.c) | `irq_thread` | `InterruptAttachThread` + `InterruptWait`: an interrupt service thread at `SCHED_FIFO`; ISR ack and `InterruptUnmask` |
| | `submit_and_wait` | kick and sleep until the interrupt thread signals; device timeout marks the device broken |
| | `vcrypto_hw_reclaim` | a new instance destroys the sessions a killed one left in the device |
| | `vcrypto_hw_close` | orderly shutdown: destroy sessions, reset the device, turn off bus mastering |
| [`driver/main.c`](driver/main.c) | `devctl_checked` | rejects combine messages and checks open mode before any parsing |
| | `devctl_handler` | validates every length and id against the received size; `MsgReplyv` with 3 IOVs |
| | `ocb_calloc`, `ocb_free` | the custom OCB: sessions belong to a descriptor and die with it |
| | `drop_privileges` | `procmgr_ability`: keep only `interrupt`, lock, drop root; on x86 the dispatch thread gives up port I/O first |
| | `revoke`, `session_limit` | tighten-only limits from a monitor; the optional fail-safe quota |
| [`plugin/qcrypto_vcrypto.c`](plugin/qcrypto_vcrypto.c) | `plugin_init` | registers only the algorithms the device advertises |
| | `dev_cipher`, `reconnect` | one `devctlv` per request; reconnect and a safe single retry after a driver restart |
| [`tools/vcsecoc.c`](tools/vcsecoc.c) | `cmac_open`, `cmac` | AES-CMAC (RFC 4493) composed from the device's AES-CBC through qcrypto: subkeys from one encrypted zero block, then one CBC request per message |
| | `verify_frame` | MAC first (constant-time compare), then freshness; a failed MAC changes no state; device unavailable means drop, never accept |
| | `cmd_score` | ground truth from the sender's own record, not from anything in the frame |
| [`tools/vcguard.c`](tools/vcguard.c) | `cmd_train`, `score_ens`, `canaries` | on-target training, the ensemble score, the canary gate |
| | `contain`, `set_limit` | tighten-only containment through `DCMD_VCRYPTO_CLIENT_LIMIT` |

There are about 7 700 lines of C: 2 900 in the driver, the plugin and the ABI header, and the
rest in the tools and tests. The build uses `-Wall -Wextra -Wshadow` and has no warnings.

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

# 3. run the whole demo, or one scene (1-9; scene 8 copies slm from your SDP to the target,
#    scene 9 needs a sealed model: scripts/guard.sh data, train, ship)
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
./vctest kat
./vctest cross 25
export LD_LIBRARY_PATH=/tmp/vc QCRYPTO_CONF=/tmp/vc/qcrypto.conf
./vcdemo check
./vcdemo loop 200
./vcadv malformed                  # also: session, io, conc 6 150, kill 10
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
| **Message passing** | The plugin and the driver share no memory and no state. Each request is one `devctlv()`: header, IV and data are gathered straight from the application's buffers, and the result is scattered straight into its output buffer.<br><br>The driver works in place in its receive buffer and answers with `MsgReplyv` (3 IOVs). Priority inheritance through message passing means the driver serves a request at the client's priority. The driver records the priority its dispatch thread actually ran at per client, and `vcadv prio` (scene 5) checks it for a client at priority 30 and one at 7. |
| **Microkernel fault isolation** | Scene 4 of the demo: the driver is killed with `SIGSEGV`, then with `SIGKILL`, while an application encrypts. The supervisor restarts it, and the plugin reconnects, re-keys and keeps its CBC chaining state.<br><br>Result: **200/200 round trips correct** across both crashes. |
| **Least privilege** | After initialisation the driver keeps only the `interrupt` ability (`procmgr_ability`, locked); port I/O is denied too. On x86, libpci needs port I/O for PCI config space: only the signal thread keeps that I/O privilege level, for the orderly shutdown, and it never handles a client message. The thread that parses client messages and the interrupt thread give it up before the driver is ready. With `-U uid:gid` it also stops running as root.<br><br>The node is `0660`, owned by that uid/gid. See [Security model](#security-model). |
| **libpci / pci-server** | `pci_device_find/attach(EXCLUSIVE)`, BAR mapping through `pci_device_map_as`, a walk of the virtio vendor capabilities through `pci_device_cfg_rd*`, and bus mastering. Bus mastering is turned off again on shutdown. |
| **Interrupts** | An interrupt service thread: `InterruptAttachThread` + `InterruptWait` in a dedicated `SCHED_FIFO` thread (priority 63, the highest unprivileged priority; set with `-P`). The QNX 8.0 programmer's guide calls this the preferred method ([docs](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/inthandler_Thread_or_Event.html)). The thread acknowledges through the ISR register, calls `InterruptUnmask` and reads the ISR register once more, so a completion during the unmask cannot leave the line stuck. No code runs in kernel ISR context.<br><br>If the kernel refuses the attach, the thread falls back to `InterruptAttachEvent`, and then to polling. The status page shows which one is in use: `irq 10 (interrupt service thread)`. |
| **Physical memory for DMA** | `mmap(MAP_PHYS\|MAP_ANON)` + `mem_offset64()` for the rings and the bounce buffer. The memory is uncached on non-x86. Keys and plaintext are wiped from the bounce buffer and the receive buffer after every request, including on error paths. |
| **qcrypto plugin API** | `qcrypto_plugin_ops`, `register_algorithm()`, and the cipher ops `init/encrypt/decrypt/final`. Algorithms are registered only if the device advertises them in `cipher_algo_l`.<br><br>When a context is re-initialised with the same key and direction, it keeps its device session. |
| **qcrypto.conf tags** | Per-program routing: `vcrypto tags=hw` / `openssl-3 tags=*`. If the driver isn't running, the plugin registers nothing and qcrypto falls through to software. |
| **SLM, mkqnximage** | [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml) starts the driver once `/dev/pci` exists, holds back dependants until `/dev/vcrypto` exists, and restarts it after a crash (scene 8). [`config/mkqnximage/opt_vcrypto`](config/mkqnximage/opt_vcrypto) adds the driver, the plugin and a `qcrypto.conf` to an image. |
| **slog2, procmgr_daemon, signals** | Logs go to slog2. `SIGTERM` is handled by a `sigwait()` thread that performs an orderly shutdown: it destroys every device session, resets the device and turns off bus mastering. |

## Results (QNX OS 8.0.0 x86_64 in QEMU)

The full log of one run of all nine demo scenes is in [`evidence/demo-run.log`](evidence/demo-run.log).

- **NIST SP 800-38A** CBC-AES128/256 known-answer tests: PASS. ECB and CTR are reported as skipped because the
  QEMU builtin backend offers only CBC.
- **Device == OpenSSL**: 75/75 random requests (1 B to 64 KiB, AES-128/192/256-CBC), and decrypt(encrypt(x)) == x.
- **Through qcrypto**: 12/12 checks.
  - Covered: 3 key sizes × (no padding, PKCS7, ISO 7816, and in-place `in == out`).
  - Output is byte-identical to `qcrypto-openssl-3.so`, with random sizes and odd chunking (1 B to 70 KB per update).
- **Crash recovery**: two driver crashes under load; the application saw 0 failed operations.
  - The new instance reclaims the device sessions the crashed one left behind.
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
- **Production start-up** (scene 8): QNX SLM starts the driver from
  [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml), restarts it after `SIGSEGV` and
  `SIGKILL` (150/150 round trips correct), and stops it in order with `slmctl`.

**Timing: only this driver, and no comparisons.** The QNX non-commercial licence (s. 4.6(i))
does not allow publishing performance evaluations of QNX software. On the hackathon forum the
organisers explained that measurements of an entrant's own software are fine
([thread](https://qnx.devpost.com/forum_topics/45882-can-hackathon-entries-publish-latency-measurements-made-on-qnx-8-0)). So this repository publishes the timing of `devc-vcrypto` itself
(see [Real-time behaviour](#real-time-behaviour)) and nothing that measures QNX or compares the
driver with QNX's software crypto. `vctest bench` and `vcdemo bench` compare the device with
OpenSSL; they are in the repository so that you can measure on your own system, and their
results are not published here.

## Security model

| | |
|---|---|
| **Trust boundary** | Clients are untrusted. Every length, IV size, key size, session id and open mode is checked before the device is touched.<br><br>Requests that are part of a combine message are rejected. Until this was fixed, such a message let a client make the driver read and write past its receive buffer. The regression test is `tests/combo.c`. |
| **Who may use the device** | `/dev/vcrypto` is `0660` and belongs to the `-U uid:gid` of the driver, so access is granted through group membership. Root clients are always allowed.<br><br>`O_RDONLY` descriptors may only read the status page and `DCMD_VCRYPTO_INFO` (and, for root or the monitor uid, `DCMD_VCRYPTO_CLIENTS`). |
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
  little per interrupt: read the ISR status, unmask, wake the requester.
- **Serialisation.** There is one request in flight per device: one data queue and one dispatch
  thread. A high-priority client waits at most for the request that is already on the device;
  the request size limit (64 KiB, `max key / req` on the status page; the driver refuses larger
  requests) bounds that wait.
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
| `-i n` / `-p path` | n-th virtio-crypto device / path to register |
| `-M qemu-virt` | virtio-mmio windows of the QEMU `virt` machine (AArch64) |
| `-K` | require six AES-CBC known-answer checks before registering the device. [Checked pair mode](docs/ADMISSION.md) enables this on every restart. |

**System-wide installation:**
1. Copy `qcrypto-vcrypto.so` next to the other qcrypto plugins.
2. Add `vcrypto tags=<program names>` *above* the `*` line in `/etc/qcrypto.conf`.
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
| `include/vcrypto.h` | the devctl ABI between the driver and its clients |
| `tools/` | `vctest` (KAT, OpenSSL cross-check), `vcdemo` (qcrypto-only application), `vcota` (OTA use case), `vcsecoc` (SecOC-style messages between two ECUs), `vcguard` (learned guard) |
| `tests/` | adversarial regression tests (`vcadv`, `vccombo`), the message fuzzer (`vcfuzz`), the abuse generator (`vcabuse`) and the timing of the driver (`vcbench`) |
| `config/` | SLM configuration and the mkqnximage option `--vcrypto` |
| `scripts/` | build/deploy loop, QEMU launchers, restart supervisor, scripted demo, guard experiments |
| `codelab/` | [the codelab](codelab/qnx-virtio-crypto-driver/qnx-virtio-crypto-driver.md), in the Markdown format of the QNX codelabs repository |
| `docs/` | [SAFETY](docs/SAFETY.md), [AI](docs/AI.md), [MODEL_CARD](docs/MODEL_CARD.md), [AARCH64](docs/AARCH64.md), [PAIR](docs/PAIR.md), [ADMISSION](docs/ADMISSION.md), [RESILIENCE](docs/RESILIENCE.md), [STRATEGY](docs/STRATEGY.md), [HANG](docs/HANG.md), [DEMO](docs/DEMO.md) (video script), [DEVPOST](docs/DEVPOST.md) (submission text) |
| `evidence/` | logs of the demo, two-ECU, fuzz, AArch64 and vcguard runs that back the results above |
| `video/` | Earlier film and renderer. [The missing 105](docs/DEMO.md) uses the ECU log and the [Arm serial recording](evidence/pair-run.cast). |

## Limitations

- **Test platform.**
  - Tested only under QEMU (TCG), x86_64 and AArch64, with no physical virtio-crypto hardware.
  - The QEMU builtin backend offers AES-CBC only, so ECB/CTR/XTS are untested against a device.
  - AArch64 used a disk-less image, so SLM was not run there.
- **Driver design.**
  - One request in flight per device, served by a single dispatch thread.
  - INTx only, no MSI-X.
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
  - No message rate is measured or claimed.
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
3. **Multi-queue and MSI-X.** One data queue per CPU, several requests in flight, a thread
   pool in the resource manager.
4. **AEAD, hash and MAC.** AES-GCM, SHA-2 and AES-CMAC through the same plugin, so TLS can use
   the device and SecOC no longer has to compose its CMAC in the client. Needs a backend that
   offers them; QEMU's builtin one offers only AES-CBC.
5. **Key handles.** virtio-crypto sessions are created from raw keys, so the guest sees every
   key it uses. Keys that must stay inside an HSM need the session request to carry a key ID.
   That takes a spec extension or a vendor service in the hypervisor. Only
   `DCMD_VCRYPTO_SESSION_CREATE` would change.
6. **A devcrypto backend.** A plugin for QNX's `devcrypto` service that forwards to
   `/dev/vcrypto`, so applications that use `/dev/crypto` can use the device too.

## Licence

Apache-2.0, see [LICENSE](LICENSE). QNX, QNX SDP and the qcrypto library are © BlackBerry
Limited / QNX Software Systems and are not part of this repository.
