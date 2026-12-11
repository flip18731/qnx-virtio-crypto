# Devpost submission text

Copy the sections below into the Devpost form. Category: **Low-level Software**.
Bonus prize to tick: **Best use of QNX-specific Technologies**.
Do not add performance figures: the QNX non-commercial licence (s. 4.6(i)) does not allow
publishing them without BlackBerry's written approval.

---

## Tagline (one line)

The missing QNX 8.0 driver for virtio-crypto: hardware crypto for virtual machines that keeps
working while the driver itself is crashed and restarted.

## For judges: where to find the evidence

| What you want to check | Where | Time needed |
|---|---|---|
| It runs on QNX 8.0 and finds the device | Video 0:15; `evidence/demo-run.log` scene 1 | 1 min |
| Correct crypto | NIST SP 800-38A vectors and 75 random requests == OpenSSL: `evidence/demo-run.log` scene 2 | 1 min |
| Unchanged apps use it through qcrypto | 12/12 hw == sw checks, one line in `qcrypto.conf`: scene 3 | 1 min |
| Survives driver crashes | `SIGSEGV` and `SIGKILL` during load, 200/200 correct: scene 4; OTA install across two crashes, same SHA-256: scene 7 | 2 min |
| Hostile clients cannot break it | 86 adversarial checks plus 1 000 000 fuzzed messages: scene 6, `evidence/fuzz-run.log` | 2 min |
| Runs on AArch64 too | Same source on QNX 8.0 aarch64le (QEMU `virt`) over a new virtio-mmio transport; scenes 1–7 and 1 000 000 fuzzed messages pass: `evidence/aarch64-run.log`, `docs/AARCH64.md` | 2 min |
| Abuse within the limits is contained | `vcguard`, a learned one-class guard that can only tighten limits: all churn/scan/hoarding processes contained, no normal one, over 5 seeds; 3 of 6 attacks written after the model was frozen contained; compared honestly with rules and max-|z| combined; live, a new client fails during hoarding without the guard (2 failed) and works with it (0 failed). Baselines, ablation and honest limits: `docs/AI.md`, `docs/MODEL_CARD.md`, `evidence/vcguard/` | 5 min |
| Failure behaviour is designed, not accidental | `docs/SAFETY.md`: 40 failure modes with detection, reaction and the test that shows each | 5 min |
| Production start-up | QNX SLM starts, monitors and restarts it: `config/slm-vcrypto.xml`, scene 8; mkqnximage option `--vcrypto=yes`: `config/mkqnximage/` | 3 min |
| Code quality | ~5 800 lines of C (driver, plugin, tools, tests), `-Wall -Wextra -Wshadow` clean, Apache-2.0 | – |
| Build it yourself | README "Build and run": `scripts/dev.sh build`, `deploy`, `scripts/demo.sh` | 15 min |

## Inspiration

Cars and machines are moving from dozens of control units to a few powerful chips that run
several operating systems side by side in virtual machines. Those guests still need crypto
for secure boot, OTA updates and secure communication, and the host usually has a crypto
engine. The standard way to pass that engine into a VM is **virtio-crypto**, a device in the
OASIS virtio specification that Linux has supported for years. I found no public
virtio-crypto driver for QNX (checked 10 Dec 2026). QNX 8.0 ships a crypto framework,
qcrypto, but nothing connects it to that device. "Write the driver nobody has written
yet" described the gap exactly.

## What it does

- **`devc-vcrypto`** is a user-space QNX resource manager that owns the virtio-crypto PCI
  device. It handles virtqueues, DMA memory and interrupts, and publishes `/dev/vcrypto`.
- **`qcrypto-vcrypto.so`** is a plugin for QNX's qcrypto library. Existing applications get
  AES from the device without code changes. One line in `qcrypto.conf` decides which programs
  use the device and which stay on OpenSSL.
- **Crash-proof by design.** Kill the driver in the middle of an encryption and the
  supervisor (or QNX SLM) restarts it. The new instance reclaims the old device sessions, the
  plugin reconnects transparently, and the application sees correct output.
- **Untrusted clients.** Every request is validated, sessions are bound to the descriptor that
  created them, quotas stop one process from starving the others, the driver drops root and
  keeps only two abilities.
- **A learned guard that can only take privileges away.** `vcguard` learns normal use of
  the crypto service from per-client counters the driver exports, and when one client stops
  looking normal it asks the driver to tighten that client's limits. The driver never loosens
  a limit, so the AI can make the system stricter for one client, never weaker.
- **A real use case.** `vcota` authenticates an OTA update image (HMAC-SHA256), decrypts it on
  the device, installs it atomically, and rejects a tampered image without writing anything (also one changed after the HMAC check),
  even with the driver killed twice during the install.

## How I built it

- QNX SDP 8.0, `qcc`, QEMU with its built-in virtio-crypto backend, on a Windows-on-ARM laptop.
- Driver: `libpci` for discovery and BAR mapping, virtio 1.x modern PCI transport, split
  virtqueues, `mmap(MAP_PHYS)` + `mem_offset64()` for DMA, `InterruptAttachEvent` with a
  dedicated `SCHED_FIFO` thread, `resmgr`/`iofunc` with a custom OCB for per-client sessions,
  `devctlv()`/`MsgReplyv()` for scatter/gather requests (one copy into the DMA bounce buffer), `procmgr_ability` to drop privileges,
  `slog2` for logging.
- Plugin: the qcrypto plugin API (`register_algorithm`, cipher ops), with streaming,
  in-place operation and padding handled by libqcrypto.
- Tests: known-answer tests, cross-checks against OpenSSL, an adversarial suite of 86
  checks, a message fuzzer with an OpenSSL oracle, and a scripted 9-scene demo whose full
  output is committed as evidence.
- Deployment: an SLM configuration and a mkqnximage option that put the driver into a QNX
  image and start it at boot.

## How AI is used

- **What:** `vcguard`, a one-class anomaly detector: an ensemble of a 339-parameter
  autoencoder and a Mahalanobis distance over 16 per-client features. Three of them come from
  QNX message passing: the priority each request arrived at, and how many client threads sent.
  The ablation shows honestly that these three do not decide any result yet.
- **Where it runs:** trained and run *on the QNX target*, in plain C (Adam, no framework, no
  Python), deterministic per seed. Training uses only normal traffic. Thresholds come from
  processes the model never trained on.
- **What it may do:** only tighten one client's limits through the driver (1 session and
  50 requests/s, then 5 requests/s and a lower priority for its threads). Floors keep every
  client working; limits end when the process exits. It runs as an unprivileged user.
- **Why you can trust it on a safety-relevant system:** bounded, branch-free inference;
  bad input flagged, never passed (`vcguard selftest`); the model is sealed and installed
  through the project's own OTA path and the virtio-crypto device; a model that does not flag
  three canary attacks is refused; rollback is refused; the guard runs as uid 101 with two
  process abilities (read process names, change thread priorities, which it only ever
  lowers); limits are restored after a driver restart; optional fail-safe quota in the
  driver if the guard dies.
- **What it does not do, honestly:** it is not uniformly better than hand-written rules and
  max-|z| combined (it adds a slow scan and 2 vcadv processes, the combination adds one
  burst attack). The Mahalanobis part alone misses churn and forkchurn, the autoencoder
  catches them; we act on the ensemble. A client that behaves
  exactly like a legitimate application (one session per cipher request, like
  `vctest cross`), or abuses its priority at normal volume, is not detected. A legitimate application left out of training
  gets limited (so every ECU application belongs in the normal recording). The data are
  small and self-made.
- **Beyond rules and outlier tests:** churn is unusual only in the *combination* of
  features (many creates, no cipher work), so a per-feature outlier test misses it. Three
  hand-written rules, written knowing the attacks, miss descriptor abuse, a slow id scan,
  a session leak and every vcadv process. The one-class model, which knows no attack,
  contains these, and with evidence per program also a client that forks a new process
  for every burst. Every baseline, and rules OR max-|z| combined, is scored under the
  same evidence rule.
- **Explainable:** every alert names the features that did not fit and what would have had
  to be different (`why: normal at ciphers 0.2x usual (now 0.0x)` for a client that creates sessions but does no cipher work).

AI tools were also used during development (code review and writing assistance). All code
was built and every result was run on QNX.

## Challenges

- **The guard first punished a victim.** In the first live test the hoarders filled the
  device; the normal client's next request was refused, the refusal looked like abuse, and
  the guard limited the victim (42/300 round trips failed). The driver now tells "your quota"
  apart from "device full", and the victim is no longer a suspect: 300/300 in `guard.sh live`. In the full demo run it still
  lost 17 round trips in the second before containment, because it held no session yet
  (`docs/AI.md` explains the race).
- **The guard fed itself.** Requests refused by the guard's own rate limit counted as new
  evidence and pushed a contained client to the next level. Consequences of a limit are now
  counted apart (`throttled`) and are not evidence. Jury reviews and new tests found more: a limited
  process escaping through a fresh slot, a null model passing the checks, id probing
  hidden as "throttled" after a revocation, and limits not restored after a driver restart
  because the guard kept a descriptor to the dead driver instance. All fixed and tested.

- **A combine-message bug.** QNX can pack several I/O messages into one. A crafted message
  made the driver read and write past its receive buffer. The adversarial tests found it;
  the driver now rejects such requests, and `tests/combo.c` keeps it fixed.
- **Crashes leave state in the device.** After `SIGKILL` no clean-up code runs, so device
  sessions leak. The new instance now reclaims them at start-up.
- **Recovery without losing data.** The plugin must retry a request after a restart without
  corrupting the CBC chain. It works because a failed request changes neither the IV nor the
  output buffer.

## Accomplishments

- A complete path from an unchanged qcrypto application to a virtual crypto device on QNX 8.0.
- Zero failed operations across driver crashes, shown live.
- 1 000 000 fuzzed messages without a crash, hang, leak or wrong result.
- A written failure-mode analysis in which every row points to a test.
- An AI component that is evaluated against baselines, over seeds, with an ablation, and
  that is allowed to fail: whatever it does, the driver's static limits still hold.

## What I learned

How QNX's microkernel design changes driver work: a driver is just a process, so a crash is
an event you can design for and test, not a system failure. Message passing gives clean
trust boundaries and priority inheritance for free.

## What's next

1. Read virtio-mmio slots from the device tree and test as a QNX Hypervisor guest (the transport itself is done).
2. SMMU (`smmuman`) to confine device DMA on real hardware.
3. Multiple queues and MSI-X.
4. AES-GCM and SHA-2, so TLS can use the device.
5. Key handles: virtio-crypto sends raw keys to the device today. Keys that never leave an
   HSM need a spec extension or a vendor service; the devctl ABI already separates session
   creation from data requests to make that change local.

## Built with

C, QNX SDP 8.0, QNX OS 8.0, qcrypto, on-device machine learning (autoencoder, Mahalanobis), libpci, resource manager framework, SLM, mkqnximage,
QEMU, virtio-crypto, OpenSSL (test oracle only).
