# Failure modes, detection and reaction

This is an FMEA-style table (failure mode and effects analysis) for `devc-vcrypto` and
`qcrypto-vcrypto.so`. For every failure mode it lists how the failure is detected, how the
system reacts, and the test or review that covers it. It is not a certified safety case: the driver was
developed and tested under QEMU only. It is meant to show that the failure behaviour is
designed and tested, not left to chance.

**Coverage.** Of 47 failure modes, 37 have an automated test or logged run, 7 rely on review
or design for at least one part (D5, D8, D9, D12, K1, K2, A3), 1 has a manual test
(P3), and 2 remain open (D7, K3). A3 includes an untested power cut. The interrupted
installation on a RAM disk covers only the I/O error path.

Test references:
- `demo.sh N`: scene N of [`scripts/demo.sh`](../scripts/demo.sh); the run is logged in
  [`evidence/demo-run.log`](../evidence/demo-run.log).
- `vcadv Mx/Sx/Cx/Rx`: a check in [`tests/adv.c`](../tests/adv.c).
- `vccombo`: [`tests/combo.c`](../tests/combo.c).
- `vcfuzz Fx`: an invariant of the fuzzer in [`tests/fuzz.c`](../tests/fuzz.c).
- [Two-device test](PAIR.md) on an Arm guest with [serial output](../evidence/pair-run.log).
  The shell supervisor restarts the driver on alternating virtual devices. QNX SLM runs
  separately on x86_64 in scene 8.

## 1. Driver failures

| # | Failure mode | Effect if unhandled | Detection | Reaction | Evidence |
|---|---|---|---|---|---|
| D1 | Driver exits during a workload | Applications lose their crypto service | The client sees a stale connection and the supervisor observes the process exit | The supervisor restarts the driver. The default plugin retains the key and CBC state to recreate the session and retry | `demo.sh 4` completed 200 round trips, scene 7 installed a 12 MiB image with a matching digest, and scene 8 completed 150 round trips under QNX SLM. A separate [Arm lab test](ADMISSION.md) stops after AES completes and before the reply. The client verified three blocks, with block two computed twice. |
| D2 | Driver is killed (`SIGKILL`), no clean-up code runs | Device sessions of the dead instance stay allocated in the device | The new instance cannot know the old session ids | At start-up the new instance destroys all session ids the backend could have issued ("reclaimed N stale device session(s)") | `demo.sh 4` and `demo.sh 7`, log line `reclaimed 1 stale device session(s)` |
| D3 | Device does not complete a request | The dispatch thread blocks for ever; all clients hang | Timeout `-t` (default 5000 ms) on the completion wait | The ring state is unknown and a late DMA could corrupt the next request, so the driver exits on purpose. The supervisor starts a fresh instance, which resets the device. Clients see `ETIMEDOUT` once and reconnect | Logged run on Arm, [`evidence/hang-run.log`](../evidence/hang-run.log), `node tests/check-hang.cjs`: a test-only build suppresses the doorbell for one request, the unchanged timeout fires after 5 s, the driver exits with status 1, a replacement passes its self-test and the same installer finishes with the correct image; without a replacement the update is refused. A simulated missing completion, not a physical hang ([docs/HANG.md](HANG.md)) |
| D4 | Device reports an error status for a request | Wrong or missing output | Status byte of the virtio-crypto request | The status is returned to the client in `hdr.status`; the error counter on the status page increments; the plugin returns a qcrypto error instead of data | `vcadv M2`, `M5` |
| D5 | Device forgets a session (`INVSESS`) | Requests fail although the client did nothing wrong | Status `VIRTIO_CRYPTO_INVSESS` | The plugin re-creates the session and retries once | Code (`retryable()` in the plugin); QEMU does not drop sessions, so this path is not injected |
| D6 | Orderly shutdown (`SIGTERM`) while sessions exist | Device keeps sessions and DMA addresses of freed memory | `sigwait()` thread | Destroy every session, reset the device, turn off bus mastering, then free memory | `demo.sh 8`: `slmctl stop` removes `/dev/vcrypto`; slog2 shows `bus mastering off (PCI command 0x103)`. Until 11 Dec 2026 the bus-mastering step failed silently whenever the driver ran in the background (`procmgr_daemon()` closed libpci's connection); the device reset still stopped DMA. Found by logging the result, fixed with `PROCMGR_DAEMON_NOCLOSE` |
| D7 | Driver hard crash leaves DMA addresses in the device | A real device could write into memory that has been reused | Not detectable by the guest | QEMU's builtin backend processes a request during the doorbell write, so no DMA should be pending when the driver dies; this follows from QEMU's design and is not tested here. On hardware the SMMU (`smmuman`) has to confine device DMA | Open point, see README Roadmap |
| D8 | A request arrives while `SIGTERM` shutdown is running | The dispatch thread writes into the bounce buffer that shutdown has just freed, and crashes on the way out | `vcrypto_hw_close()` sets `closing` under the device lock | Every device entry point checks `closing`, `broken` and the buffer under the lock and refuses with `EIO`; the queue rings are freed only after the device reset | Code review (`vcrypto_hw.c`, `usable()`); a narrow race, not injectable reliably |
| D9 | `InterruptWait()` fails permanently | The interrupt thread spins at FIFO priority 63 and starves normal threads | Return value other than `EINTR` | The interrupt thread logs, marks the interrupt as gone and exits; requesters then poll every 1 ms instead of sleeping until the 100 ms lost-interrupt watchdog | Code review (`vcrypto_hw.c`, `irq_thread()`, `submit_and_wait()`) |
| D10 | An interrupt is lost | A requester sleeps although its request is complete | A 100 ms watchdog on the wait re-checks the ring | The completion is found and counted apart (`by the lost-interrupt watchdog` on the status page), so lost interrupts are visible. The watchdog also clears the ISR status, so a line left high cannot block later interrupts | Status page; scene 1 shows the counters |
| D11 | A request completes between the ISR read and `InterruptUnmask` | The line rises while masked, the edge is lost and the line stays high: no interrupt ever arrives again. This bug was real: during `guard.sh data` 38,192 completions went to the watchdog | The watchdog counter on the status page | The interrupt thread reads the ISR status again after the unmask | Status page in `demo.sh 1` and `5` after the fix: 0 completions found by the watchdog |
| D12 | The device returns a wrong descriptor, or claims to have written more bytes than the chain allows | A stale or foreign completion is taken for the current request | `used_ok()` checks every used element: head descriptor 0 (one request in flight) and length at most the device-writable bytes of the chain | Logged and counted as an error; the device is marked broken and the driver exits on purpose, as after a timeout (D3), so a fresh instance resets the device | Code review (`vcrypto_hw.c`, `used_ok()`); QEMU cannot be made to return a wrong element |

## 2. Client failures and hostile clients

| # | Failure mode | Effect if unhandled | Detection | Reaction | Evidence |
|---|---|---|---|---|---|
| C1 | Malformed request (length, IV size, key size, header vs. message size) | Out-of-bounds read or write in the driver | Every field is checked against the received message size before the device is touched | `EINVAL` / `EMSGSIZE`; the driver keeps running | `vcadv M1`–`M13` (54 checks) |
| C2 | Combine message (`_IO_COMBINE_FLAG`, e.g. `lseek` + `devctl`) | The devctl payload is not where the driver expects it: read/write past the receive buffer. This bug was real and is fixed | The devctl handler checks that the request is not part of a combine message | Rejected; driver alive | `vccombo 16`, `vccombo 4000`; `vcfuzz` sends random combine messages |
| C3 | Client uses another client's session id | Cross-client use of a key | Sessions are bound to the descriptor (OCB) that created them | `ENOENT` | `vcadv S3`, `S3b`, `S4` |
| C4 | Client exhausts device sessions | Other clients are denied service | Quotas: 64 sessions per descriptor and 64 per process; the device has 256 | `EAGAIN` for the hog; other processes still get sessions | `vcadv S5`, `S7` |
| C5 | Client dies or closes without destroying its sessions | Device sessions leak until the device is full | The kernel closes the OCB when the process dies | The driver destroys all sessions of that OCB | `vcadv S6`, `R1` (clients killed mid-request), `C3` |
| C6 | Unprivileged or read-only client | Unauthorised use of the device | Node mode `0660` plus the open mode of the descriptor | Users outside the driver's uid/gid get `EACCES` on open (POSIX permissions of the node); an `O_RDONLY` descriptor may only read the status page and `DCMD_VCRYPTO_INFO` (and, for root or the monitor uid, `DCMD_VCRYPTO_CLIENTS`); every other device request gets `EBADF` | `vcadv R3j`; `vcadv R4` shows the permitted uid can use it; `ls -l` in `demo.sh 1` |
| C7 | Many clients and threads in parallel | Data mix-up between requests | One request in flight per device; per-OCB state | Every result compared with OpenSSL | `vcadv C1`, `C2` |
| C8 | Arbitrary, random messages | Any unforeseen path: crash, hang, leak, wrong result | Fuzzer invariants | No crash or restart (F1, F3), no hang (10 s watchdog per message, F1), no session leak (F4), results stay correct during and after fuzzing (F2, F5) | `vcfuzz`, see below |

## 3. Plugin failures

| # | Failure mode | Effect if unhandled | Detection | Reaction | Evidence |
|---|---|---|---|---|---|
| P1 | Driver absent at cold start or wrong provider selected | A client expecting device AES could silently use software | The sample wildcard allows OpenSSL to serve `hw`. [The client helper](../tools/vcprovider.h) checks `qcrypto_plugin_name` on the selected AES context | The default allows fallback. With `VCRYPTO_REQUIRE_DEVICE=1`, `vcota`, `vcsecoc` and `vcdemo` refuse other AES providers on `hw`. HMAC and SHA-256 remain software operations. | [Arm log](../evidence/pair-run.log) cases `fallback`, `refused`, `misrouted` and `provisioned`. The plugin name identifies the selected implementation within a trusted configuration. |
| P2 | Driver restarts while the application holds a context | The context's session id is stale | `EBADF`/`ESRCH`/`ENOENT` from the driver call | The default plugin attempts to reconnect 150 times with 20 ms sleeps and retries the cipher request once. Calls and scheduling add time. A persistent outage returns an error. | `demo.sh 4`, [ECU drop](../evidence/ecu-run.log) and [Arm log](../evidence/pair-run.log) cases `interrupted` and `switched` |
| P3 | Key copy in the application process is unwanted | A memory dump of the application reveals the key for longer | – | Build option `PLUGIN_NO_KEY_CACHE=1`: no key copy. After a restart the next request fails with `QCRYPTO_R_EIO` and the application re-initialises with its key | Tested by hand: one `I/O error`, then the application continues |

## 4. Key material

| # | Failure mode | Effect if unhandled | Reaction | Evidence |
|---|---|---|---|---|
| K1 | Key or plaintext left in driver memory | Disclosure through a later request or a core dump | The bounce buffer and the receive buffer are wiped after every request, including error paths; the driver never stores a key | `main.c`, `vcrypto_hw.c` |
| K2 | Timing leak when the plugin compares keys | Key bits leak through timing | Constant-time comparison (`ct_equal`) | Plugin code |
| K3 | Keys pass through the guest at all | A compromised guest sees its keys | Not solvable within virtio-crypto today: sessions are created from raw keys. Needs key handles (spec extension or vendor service) | README Roadmap item 5 |

## 5. Abuse within the limits, and the guard itself (vcguard)

The guard is described in [AI.md](AI.md). Its evidence is in
[`evidence/vcguard/`](../evidence/vcguard/); `guard.sh X` refers to [`scripts/guard.sh`](../scripts/guard.sh).

| # | Failure mode | Effect if unhandled | Detection | Reaction | Evidence |
|---|---|---|---|---|---|
| G1 | A client churns sessions, probes ids, abuses descriptors, or several processes hoard sessions, each within its quota | Device fills up or is kept busy; other clients are refused | vcguard: one-class ensemble on per-client counters, evidence over several windows | Tighten-only limits for that process, enforced by the driver: level 1 = 1 session (excess revoked) + 50 requests/s, level 2 = 5 requests/s and high-priority threads lowered | `guard.sh eval`, `novel`, `novel2`: every such attack contained except 1 of 3 vcfuzz and 2 of 3 short vcadv processes, no normal process; `soak`: 24 normal runs, nothing contained; `guard.sh live` vs `control`: a new client during hoarding 0 vs 2 KAT failures; `level2`: priority 30 → 8 |
| G2 | A normal client is starved because others filled the device | The victim's refusals look like abuse and the victim gets limited. This bug was real: 42/300 failed round trips in the first live run | The driver tells its own quota (`quota_hits`) apart from a full device (`starved`) | `starved` is not a feature; victims are not held responsible | `guard.sh live` after the fix: 300/300 |
| G2b | The guard's own limits count as new evidence | A wrongly limited client is pushed to the next level by the guard itself. This bug was real | The driver counts rate-limit refusals, refusals by a lowered quota and uses of a session id it revoked (the last 64 per client) as `throttled`; probing other ids still counts as rejected | `throttled` is not a feature | `guard.sh live`: level 2 is reached only by continued churn (`why: normal if usual: recent-churn 0.3904 (usual 0.0982), ciphers 0.0x usual, ...`) |
| G3 | Wrong, corrupted or malicious model | Too-strict limits; or, if the guard could raise limits, abuse let through | Loader: magic, CRC-32, finite parameters, scales, threshold bounds, three canary attacks must be flagged, version; `run` refuses a model with masked features | The model is refused. Even an accepted bad model can only lower limits, never below the floors (≥ 1 session, ≥ 5 requests/s); the driver ignores any raise | `vcguard selftest` (canaries); `guard.sh ship`, `rollback`; `guard.sh seeds`: on the final recording the seed-1 model was refused by this check (AI.md) |
| G4 | Model replaced in transit or rolled back to an older version | An attacker-chosen or outdated model | HMAC-SHA256 of the sealed model (`vcota`); a version state file, and the driver's raise-only minimum (`DCMD_VCRYPTO_MODEL_MIN`, start-up floor `-V`) | Refused before anything is written; an older version is refused by the driver even when the state file is deleted | `guard.sh ship`: one flipped byte rejected; `guard.sh rollback` |
| G5 | Adversarial input values (NaN, ∞, huge counters) | Score becomes NaN and compares as "normal" | Features clamped; activations clamped | Non-finite or out-of-range input saturates and is flagged (fail closed) | `vcguard selftest` (6 bad values × 20 features, 100,000 random vectors) |
| G6 | Guard crashes, hangs or is starved | No more detection | Driver tracks the monitor's last poll (status page: `monitor: LOST` after 5 s) | Limits already set stay. With `-F n` the driver refuses new sessions above `n` per process until a monitor polls again. The guard runs at priority 50 and does bounded work per window | `guard.sh failsafe`: guard killed → `monitor: LOST (fail-safe quota in force)`, a hoarder gets 2 sessions; guard back → 64 again |
| G7 | Guard compromised | Attacker controls a privileged process | – | The guard runs as uid 101 and keeps two abilities, reading process names and changing thread scheduling (level 2; `-D` drops it), and locks all others away. Through the driver it can only tighten. Residual risk: `SCHEDULE` has no subrange in QNX, so a compromised guard could change any thread's priority (the code only lowers, keeps the policy, and never raises) | `guard.sh live`: `pidin` shows uid 101 |
| G8 | Legitimate high-priority client, or a new legitimate application | False positive | – | High-priority normal use is in the training data. A new application needs retraining; until then the floors keep it working in a degraded mode, and limits end when it exits | `guard.sh eval`: priority 30/40 runs of vcdemo not flagged; `guard.sh unseen`: vctest, left out of training, **is** contained, so every ECU application belongs in the training data |
| G8b | A client forks a new process for every burst, so no process collects evidence | Abuse never contained | Evidence per program (executable name) as well as per process | While the program is a suspect, each new process of it is contained at level 1 on sight | `guard.sh rotate`: 27 of 28 processes contained, an idle legitimate client not; `novel2`: 14 of 15 |
| G8c | Driver restarts while clients are limited | The fresh instance has no limits | vcguard notices the restart (telemetry fails), reopens the device | Limits of processes that reconnect are applied again. This was a real bug: vcguard kept its dead descriptor | `guard.sh restart` |
| G8d | The overflow slot (several untracked processes) looks anomalous | Innocent processes limited together | – | Reported, never contained. The driver gives all overflow processes together one quota of 4 sessions, so taking every slot with idle clients does not open a way around the guard | `guard.sh overflow`: 4 hoarders in the overflow slot hold 4 sessions in total |
| G8e | A legitimate client's start-up looks unusual (open, create, no cipher work yet) | A normal client is contained right after it starts. This bug was real: the temporal memory was seeded with the first window, kept the start-up churn for seconds, and `guard.sh live` contained vcdemo | – | The memory starts at zero and each window adds one fifth of its value, so the first window weighs no more than any later one | `guard.sh live` and `soak` after the fix (see AI.md) |
| G8f | An ordinary tool such as `grep` reads the status page | The C library's `isatty()` sends a terminal devctl; counted as a rejected request, it made `grep` look like a prober. This bug was real: `guard.sh soak` contained `grep` | The driver answers devctls of other classes with `ENOTTY` and does not count them | Only malformed requests of the driver's own class count as errors | `guard.sh soak` after the fix |
| G8g | A client holds many sessions but stays inside what normal clients do | Learned quotas cap it; the guard does not flag it | Per-program quota learned from the normal recording: max(2 × most held, most held + 4), 4 to 64; unknown programs 16 | vcguard applies the quota when it first sees the process (within one poll); the driver revokes sessions above it and enforces it from then on (`VCRYPTO_LIMIT_PROFILE`, tighten-only) | `guard.sh profile`: 4 hoarders briefly reach 40–47 sessions each, then hold 16 each (65 open in total) and a new client passes its known-answer test |
| G8h | An attacker tunes its behaviour to stay just under the score threshold | Abuse inside the detector's blind spot | – | **Bounded, not prevented**: `guard.sh frontier` searches for such covers and measures what they achieve (see AI.md, "How far an attacker can go unflagged") | `guard.sh frontier`: unflagged, one process holds at most 10 sessions |
| G9 | Priority abuse at normal volume | Client uses its priority to crowd out others | **Partly**: the accepted model contains ab-prio through the QNX priority features (every accepted seed); without them it does not | Not relied on: priority abuse belongs to the system's scheduling policy | `guard.sh eval`: ab-prio 1 of 1 contained; `ablate`: 0 of 1 without the QNX features |

## Fuzzing

`vcfuzz N seed procs` runs `procs` processes that each send `N` random messages:
- raw `_IO_DEVCTL`, `_IO_READ` and combine messages with random header fields;
- mutated session-create, session-destroy and cipher requests, with lengths biased to
  boundaries (0, 15/16/17, 64 KiB ± 1, `0xFFFFFFFF`, …);
- random open and close of descriptors in every open mode.

Every 64 messages each process sends a valid request whose result must equal OpenSSL. The seed
is printed, so a failing run can be repeated exactly.

Result of the recorded run: see [`evidence/fuzz-run.log`](../evidence/fuzz-run.log).

## Application level: OTA update

`tools/vcota.c` shows how an application should use the device so that its own failure modes
are covered as well:

| # | Failure mode | Reaction | Evidence |
|---|---|---|---|
| A1 | Update image modified in transit | Encrypt-then-MAC: the HMAC-SHA256 is checked before anything is decrypted; a mismatch is rejected | `demo.sh 7`: one flipped byte, `REJECTED`, no output file |
| A1b | Image changed on disk after the HMAC check, before it is decrypted (time-of-check to time-of-use) | The decrypt pass computes the HMAC again over exactly the bytes it decrypts and compares it with the first; on a mismatch `OUT.part` is deleted | `demo.sh 7`: one byte changed during decryption, `REJECTED`, no output file |
| A2 | Driver exits during installation | With recovery enabled, the plugin reconnects (P2). The test compares SHA-256 with the source. | Scene 7. The [Arm test](../evidence/pair-run.log) also covers A → B → A at simulated write pauses and a separate two-client run. |
| A3 | Install aborted halfway, or power lost | The installer writes `OUT.part` and renames it after verification and a successful file sync. An I/O error removes the partial file. | In the Arm test, `interrupted` preserved the previously installed 1 MiB file and `switched` replaced it successfully. Power loss and durable flash writes remain untested. |

### Additional coverage for A1 through A3

The optional [VCOTA2 path](RESILIENCE.md) authenticates an in-memory package
snapshot and checks each decrypted chunk against an authenticated digest. It
compares two device replies until one is isolated for that installation.
The [Arm stress run](../evidence/resilience.log) includes 100 lost replies,
matching wrong results on both devices, a failed repair, and a change to the
staged file after sync. The last three conditions prevented publication.
This adds tests to the existing rows. Power loss, independent hardware failure
domains and persistent quarantine across processes remain outside this test.

### What a device switch can establish

The two devices share a QEMU process. The test stops a driver process and the supervisor
alternates device indices on restart. A session on the abandoned device can persist until
the next initialization of that device. The guest reattaches A in `CASE cleanup` and stops
it normally after B shuts down. Each status page counts the current driver instance's own
sessions. Zero open sessions cannot establish erasure of keys inside either backend.
