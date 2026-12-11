# devc-vcrypto — a virtio-crypto driver and qcrypto plugin for QNX OS 8.0

**QNX Global Hackathon 2026 · Category: Low-level Software**

`devc-vcrypto` is a user-space QNX 8.0 driver for the
[virtio-crypto](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html) device, on
**x86_64 over PCI** (`1af4:1054`) and on **AArch64 over virtio-mmio** (QEMU `virt`, see
[docs/AARCH64.md](docs/AARCH64.md)). It also adds `qcrypto-vcrypto.so`, a plugin for the QNX cryptography library.
The plugin lets qcrypto applications offload AES to the device without code changes. A line in
`qcrypto.conf` chooses which programs use it.

**Novelty.** As of 10 Dec 2026 I found no public virtio-crypto driver for QNX, neither in
QNX's own repositories and documentation nor on GitHub. The closest related work is [kodebooth/qnx-virtio](https://github.com/kodebooth/qnx-virtio)
(MIT): a generic virtio library for QNX with a GPIO driver, no crypto device and no qcrypto
integration. This project shares no code with it.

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
        │ split virtqueues, DMA bounce buffer, INTx interrupt thread
        ▼
 virtio-crypto device: PCI on x86_64, virtio-mmio on AArch64  (QEMU cryptodev here)
```

## Why this is a QNX driver, not just a Linux port

| QNX feature | How it is used |
|---|---|
| **Resource manager** (`resmgr`/`iofunc`) | `/dev/vcrypto` serves a text status page through `read()`/`pread()` and sessions/cipher operations through `devctl()`.<br><br>A custom OCB tracks each client's sessions. When a client closes the device or **dies**, the kernel closes its OCB and the driver destroys that client's device sessions. |
| **Message passing** | The plugin and the driver share no memory and no state. Each request is one `devctlv()`: header, IV and data are gathered straight from the application's buffers, and the result is scattered straight into its output buffer.<br><br>The driver works in place in its receive buffer and answers with `MsgReplyv` (3 IOVs). Priority inheritance through message passing means the driver serves a request at the client's priority. |
| **Microkernel fault isolation** | Scene 4 of the demo: the driver is killed with `SIGSEGV`, then with `SIGKILL`, while an application encrypts. The supervisor restarts it, and the plugin reconnects, re-keys and keeps its CBC chaining state.<br><br>Result: **200/200 round trips correct** across both crashes. |
| **Least privilege** | After initialisation the driver keeps only the `io` and `interrupt` abilities (`procmgr_ability`, locked). With `-U uid:gid` it also stops running as root.<br><br>The node is `0660`, owned by that uid/gid. See [Security model](#security-model). |
| **libpci / pci-server** | `pci_device_find/attach(EXCLUSIVE)`, BAR mapping through `pci_device_map_as`, a walk of the virtio vendor capabilities through `pci_device_cfg_rd*`, and bus mastering. Bus mastering is turned off again on shutdown. |
| **Interrupts** | `InterruptAttachEvent` + `InterruptWait` in a dedicated `SCHED_FIFO` thread (priority 21, set with `-P`). It acknowledges through the ISR register and calls `InterruptUnmask` (`_NTO_INTR_FLAGS_TRK_MSK`). No code runs in kernel ISR context.<br><br>The interrupt path is the default; a post-kick spin (`-s N`) is optional. |
| **Physical memory for DMA** | `mmap(MAP_PHYS\|MAP_ANON)` + `mem_offset64()` for the rings and the bounce buffer. The memory is uncached on non-x86. Keys and plaintext are wiped from the bounce buffer and the receive buffer after every request, including on error paths. |
| **qcrypto plugin API** | `qcrypto_plugin_ops`, `register_algorithm()`, and the cipher ops `init/encrypt/decrypt/final`. Algorithms are registered only if the device advertises them in `cipher_algo_l`.<br><br>When a context is re-initialised with the same key and direction, it keeps its device session. |
| **qcrypto.conf tags** | Per-program routing: `vcrypto tags=hw` / `openssl-3 tags=*`. If the driver isn't running, the plugin registers nothing and qcrypto falls through to software. |
| **slog2, procmgr_daemon, signals** | Logs go to slog2. `SIGTERM` is handled by a `sigwait()` thread that performs an orderly shutdown: it destroys every device session, resets the device and turns off bus mastering. |

## Results (QNX OS 8.0.0 x86_64 in QEMU)

The full log of one run of all nine demo scenes is in [`evidence/demo-run.log`](evidence/demo-run.log).

- **NIST SP 800-38A** CBC-AES128/256 known-answer tests: PASS. ECB and CTR are reported as skipped because the
  QEMU builtin backend offers only CBC.
- **Device == OpenSSL**: 75/75 random requests (1 B to 64 KiB, AES-128/192/256-CBC), and decrypt(encrypt(x)) == x.
- **Through qcrypto**: 12/12 checks.
  - Covered: 3 key sizes × (no padding, PKCS7, ISO 7816, and in-place `in == out`).
  - Output is byte-identical to `qcrypto-openssl-3.so`, with random sizes and odd chunking (1 B to 70 KB per update).
- **Crash recovery**: two driver crashes under load, 0 failed operations.
  - The new instance reclaims the device sessions the crashed one left behind.
- **Hostile clients** (scene 6, `tests/`): 86 checks pass, plus 5 fuzzing invariants.
  - 54 malformed-request checks.
  - 17 session-abuse checks, including a per-process quota.
  - 9 I/O-semantics checks.
  - 2 combine-message attacks.
  - 3 concurrency checks: 6 processes plus 8 threads in parallel, checked against OpenSSL.
  - 1 check that kills clients in the middle of a request.
- **Fuzzing** (`tests/fuzz.c`): **1 000 000 random messages** from 4 parallel processes (seed 20261210):
  0 driver crashes or restarts, 0 hangs, 0 leaked sessions, and all 15 628 OpenSSL oracle checks during
  fuzzing correct. Log: [`evidence/fuzz-run.log`](evidence/fuzz-run.log).
- **Use case: OTA update** (scene 7, `tools/vcota.c`): a 12 MiB update image is authenticated
  (HMAC-SHA256), decrypted on the device and installed atomically while the driver is killed
  twice (`SIGSEGV`, `SIGKILL`). The installed image has the same SHA-256 as the original. A
  copy with one flipped byte is rejected and nothing is written. The decrypt pass computes
  the HMAC again over the bytes it decrypts, so a file changed after the check is rejected too.
- **Production start-up** (scene 8): QNX SLM starts the driver from
  [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml), restarts it after `SIGSEGV` and
  `SIGKILL` (150/150 round trips correct), and stops it in order with `slmctl`.
- **Failure modes**: [`docs/SAFETY.md`](docs/SAFETY.md) lists every failure mode of driver,
  clients, plugin and key handling, with detection, reaction and the test that shows it.

**Performance figures are deliberately not published.** The QNX non-commercial development
licence (s. 4.6(i)) does not allow publishing the results of performance evaluations without
BlackBerry's written approval. `vctest bench` and `vcdemo bench` are in the repository so that
you can measure on your own system. Under QEMU TCG any such numbers would describe the
emulator, not crypto hardware.

## Security model

| | |
|---|---|
| **Trust boundary** | Clients are untrusted. Every length, IV size, key size, session id and open mode is checked before the device is touched.<br><br>Requests that are part of a combine message are rejected. Until this was fixed, such a message let a client make the driver read and write past its receive buffer. The regression test is `tests/combo.c`. |
| **Who may use the device** | `/dev/vcrypto` is `0660` and belongs to the `-U uid:gid` of the driver, so access is granted through group membership. Root clients are always allowed.<br><br>`O_RDONLY` descriptors may only read the status and `DCMD_VCRYPTO_INFO`. |
| **Isolation between clients** | Sessions belong to the descriptor that created them. Another descriptor or process gets `ENOENT` for them, and they are destroyed when the descriptor closes.<br><br>Quotas: 64 sessions per descriptor and 64 per process; the device has 256 in total. |
| **Driver privileges** | After init, only the `io` and `interrupt` abilities remain, locked, and the driver drops root with `-U`. `pidin -f anU` shows the uid. |
| **Key material** | The driver copies a key into the DMA bounce buffer for the duration of one control request and then wipes it. It never stores a key. The receive buffer is wiped after every request, including errors.<br><br>The **plugin** keeps a copy of the key in the application's own process for the lifetime of the qcrypto context. This lets it re-create its session transparently after a driver restart. The copy is compared in constant time and wiped when the context is released.<br><br>`make PLUGIN_NO_KEY_CACHE=1` (after `make clean`) builds a plugin that keeps **no** key copy. After a driver restart the next request then fails with `QCRYPTO_R_EIO`, and the application re-initialises the context with its key.<br><br>**Keys still pass through the guest.** virtio-crypto has no key handles: a session is created by sending the raw key to the device. The driver keeps keys out of its own memory, but the guest kernel and application have seen them. Keys that never leave an HSM need a backend with key IDs, which the virtio-crypto spec does not define today; see Roadmap. |
| **Device memory safety** | On shutdown the device is reset and bus mastering is turned off before memory is freed.<br><br>After a hard crash (SIGKILL) the device may still hold ring addresses. QEMU completes requests synchronously, but on real hardware this window should be closed with the SMMU (`smmuman`); see Roadmap. |
| **Device timeout** | If the device does not complete a request within `-t` ms (default 5000), the ring state is unknown and a late DMA could corrupt the next request. The driver therefore exits rather than guess. The supervisor starts a fresh instance that resets the device, and clients reconnect. |

## Learned abuse guard (vcguard)

Quotas stop a client from taking *too much*. They do not stop abuse *within* the limits:
session churn, four processes that each take 64 sessions until the device is full, probing
session ids. `vcguard` is a separate process that learns what normal use of
`/dev/vcrypto` looks like from per-client counters the driver exports
(`DCMD_VCRYPTO_CLIENTS`). When one client stops looking normal, vcguard asks the driver to
**tighten** that client's limits (`DCMD_VCRYPTO_CLIENT_LIMIT`). The driver never loosens a
limit, so the learned part can only ever take privileges away.

- **Model:** a one-class ensemble of a small autoencoder (339 parameters) and a Mahalanobis
  distance, trained on the QNX target in plain C from normal traffic only, with thresholds
  calibrated on processes the model never saw.
- **Result** on a held-out recording, 5 seeds: every churn, squat, scan, descriptor-abuse and
  hoarding process contained, no normal process contained. Of six attacks written *after*
  the model was frozen, three are contained, including one that forks a new process per
  burst. Churn-type attacks are odd only in the *combination* of features, so a per-feature
  outlier test (max-|z|) misses them; three hand-written rules miss descriptor abuse, a
  slow id scan, a session leak and every vcadv process. Against rules and max-|z|
  *combined* the model is not uniformly better: it adds the slow scan and 2 more vcadv
  processes, the combination adds one burst attack (pulse). The model needs no attack
  knowledge; the rules were written for the attacks.
- **Live:** while four hoarders hold the device, a new client fails without containment
  (KAT: 2 failed) and succeeds with it (0 failed). The guard runs as uid 101, not root.
- **Honest limits:** a legitimate application left out of training gets limited; a client that behaves exactly
  like a legitimate one, or abuses its *priority* at normal volume, is not detected.
- **Safety contract:** tighten-only, floors, bounded branch-free inference, fail-closed on bad
  input, canaries, model sealed with `vcota` and installed through the device, rollback
  refused by the driver (raise-only minimum), least privilege, limits restored after a driver restart, optional fail-safe
  quota when the guard dies (`-F`).

Details, all numbers and the reproduction steps: [docs/AI.md](docs/AI.md) and
[docs/MODEL_CARD.md](docs/MODEL_CARD.md).

## Real-time behaviour

- **Priorities.** The dispatch thread runs at the priority of the client it serves, because priority
  inheritance comes with QNX message passing. The interrupt thread runs at `SCHED_FIFO` 21
  (`-P`), so a busy mid-priority application cannot delay a completion.
- **Serialisation.** There is one request in flight per device: one data queue and one dispatch
  thread. A high-priority client waits at most for the request that is already on the device;
  the request size limit (64 KiB, `max key / req` on the status page) bounds that wait.
- **No busy-waiting by default.** Completions arrive by interrupt (`completions: 0 by
  spin-poll, N after sleep` on the status page). `-s N` enables a bounded spin for
  latency-sensitive systems.
- **Bounded failure.** A hung device costs at most `-t` ms. After that the driver exits and is
  restarted. A client waiting across a crash and restart retries for at most 3 s before it gets
  an error.

## Build and run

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

# 1. boot QNX with a virtio-crypto device. Linux: runs in the foreground with the serial
#    console, so use a second terminal for the next steps (KVM is used if available).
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
```

On the target, by hand:

```sh
cd /tmp/vc
./devc-vcrypto -U 100:100 -G 101   # daemonizes; -d foreground, -v verbose, -V oldest guard model, see -h
                                   # -G: uid that may read telemetry and set limits (vcguard)
                                   # -F n: fail-safe session quota while no monitor polls
cat /dev/vcrypto                   # status page
./vctest kat
./vctest cross 25
export LD_LIBRARY_PATH=/tmp/vc QCRYPTO_CONF=/tmp/vc/qcrypto.conf
./vcdemo check
./vcdemo loop 200
./vcadv malformed                  # also: session, io, conc 6 150, kill 10
./vcfuzz 250000 1 4                # 4 processes x 250 000 random messages, seed 1
./vcota keygen k; ./vcota seal k image image.sealed; ./vcota install k image.sealed installed
```

Driver options:

| option | meaning |
|---|---|
| `-U uid[:gid]` | run as this user after initialisation; owner of the node |
| `-m mode` | node permissions (default `0660`) |
| `-s N` | spin up to N polls for a completion before sleeping (default 0) |
| `-t ms` | device timeout (default 5000) |
| `-P prio` | interrupt thread priority (default 21) |
| `-i n` / `-p path` | n-th virtio-crypto device / path to register |

**System-wide installation:**
1. Copy `qcrypto-vcrypto.so` next to the other qcrypto plugins.
2. Add `vcrypto tags=<program names>` *above* the `*` line in `/etc/qcrypto.conf`.
3. Start the driver at boot. Two ready-made ways replace `scripts/vcrypto-supervise.sh`,
   which exists for the demo:
   - **SLM** (QNX's System Launch and Monitor): [`config/slm-vcrypto.xml`](config/slm-vcrypto.xml)
     starts the driver once `/dev/pci` exists, holds back dependants until `/dev/vcrypto`
     exists, restarts it after a crash and stops it with `SIGTERM`. Tested on the target
     (demo scene 8).
   - **mkqnximage**: copy [`config/mkqnximage/opt_vcrypto`](config/mkqnximage/opt_vcrypto) to
     `<image dir>/local/opt_scripts/` and build with
     `VCRYPTO_BUILD=<repo>/build/x86_64 mkqnximage ... --vcrypto=yes [--slm=yes]`. The image
     then contains the driver, the plugin and an `/etc/qcrypto.conf`, and starts the driver at
     boot. The option script itself is tested; a full image build with it has not been run,
     because mkqnximage does not run on the Windows-on-ARM development host.

`make ARCH=aarch64le` builds every component for AArch64. On QEMU `virt` the driver uses the
virtio-mmio transport (`devc-vcrypto -M qemu-virt`). Demo scenes 1–7 and the fuzzer pass there; see
[docs/AARCH64.md](docs/AARCH64.md) and [`evidence/aarch64-run.log`](evidence/aarch64-run.log).

## Repository layout

| path | what |
|---|---|
| `driver/` | `devc-vcrypto`:<br>- `virtio_pci.c`: virtio 1.x transports (modern PCI and virtio-mmio) and split virtqueue<br>- `vcrypto_hw.c`: virtio-crypto protocol, sessions, completion, shutdown<br>- `main.c`: resource manager, request validation, privileges |
| `plugin/qcrypto_vcrypto.c` | qcrypto plugin, with reconnect after a driver restart |
| `include/vcrypto.h` | the devctl ABI between the driver and its clients |
| `tools/vctest.c` | KAT and OpenSSL cross-check directly against `/dev/vcrypto` (plus a local-only benchmark) |
| `tools/vcdemo.c` | qcrypto-only application: hw/sw equivalence, in-place, crash loop (plus a local-only benchmark) |
| `tools/vcota.c` | OTA update use case: seal (encrypt-then-MAC), verify, decrypt on the device, atomic install |
| `tools/vcguard.c` | learned abuse guard: record, train, eval, run, selftest |
| `tests/` | adversarial regression tests (`vcadv`, `vccombo`), the message fuzzer (`vcfuzz`) and the abuse generator (`vcabuse`) |
| `config/` | SLM configuration and the mkqnximage option `--vcrypto` |
| `scripts/` | build/deploy loop, QEMU launchers, restart supervisor, scripted demo |
| `docs/SAFETY.md` | failure modes, detection, reaction, evidence |
| `docs/AI.md`, `docs/MODEL_CARD.md` | vcguard: design, results, limits, safety contract |
| `docs/DEMO.md` | video script |
| `docs/DEVPOST.md` | submission text, with a "for judges" evidence table |
| `evidence/` | logs of the demo, fuzz, AArch64 and vcguard runs that back the results above |

## Limitations

- Developed and tested only under QEMU (TCG), with no physical virtio-crypto hardware. The
  QEMU builtin backend offers AES-CBC only, so the ECB/CTR/XTS paths are untested against a
  device.
- vcguard was trained and evaluated on a small recording of this project's own clients and
  of attacks written for it, on x86_64 under QEMU. A deployment trains on its own normal traffic.
  Limits it sets last until the client process exits; a legitimate application missing from
  the training data can be limited.
- One request in flight per device. Multiple queues and batching are the obvious next step.
- INTx only; MSI-X is not used.
- Cipher service only. Hash, MAC and AEAD (e.g. AES-GCM for TLS) are in the virtio-crypto spec
  but not implemented.
- Stale-session reclaim after a crash destroys ids 0–255, which is how QEMU's backend numbers
  sessions. A backend with sparse 64-bit ids would need the ids to be kept across restarts
  (e.g. in a shared memory object).
- AArch64 has been tested only on QEMU `virt` (TCG), over virtio-mmio, with a disk-less test image
  (the SDP lacks an aarch64 `devb-virtio`); SLM (scene 8) has not been run there. The plugin
  registers nothing if the driver is not running when a process loads it.

## Roadmap: QNX Hypervisor and AArch64

1. **virtio-mmio: done** for QEMU `virt` ([docs/AARCH64.md](docs/AARCH64.md)). Next: read the mmio
   slots and interrupts from the device tree instead of `-M`, and test as a QNX Hypervisor guest.
2. **SMMU.** Use `smmuman` to restrict device DMA to the driver's buffers, and negotiate
   `VIRTIO_F_ACCESS_PLATFORM`.
3. **Multi-queue and MSI-X.** One data queue per CPU, several requests in flight, a thread pool in the resource manager.
4. **AEAD and hash.** AES-GCM and SHA-2 through the same plugin, so TLS and SecOC can use them.

5. **Key handles.** virtio-crypto sessions are created from raw keys, so the guest sees every
   key it uses. For keys that must stay inside an HSM, the session request needs a key ID
   instead of key bytes: either a virtio-crypto spec extension or a vendor-specific service in
   the hypervisor's device model. The devctl ABI already separates session creation from
   data requests, so only `DCMD_VCRYPTO_SESSION_CREATE` would change.

Items 1–4 would let a guest use the host's crypto hardware through the hypervisor; item 5 is
what it takes for the guest to also stop seeing the keys.

## Licence

Apache-2.0, see [LICENSE](LICENSE). QNX, QNX SDP and the qcrypto library are © BlackBerry
Limited / QNX Software Systems and are not part of this repository.
