# Failure modes, detection and reaction

This is an FMEA-style table (failure mode and effects analysis) for `devc-vcrypto` and
`qcrypto-vcrypto.so`. For every failure mode it lists how the failure is detected, how the
system reacts, and the test that shows it. It is not a certified safety case: the driver was
developed and tested under QEMU only. It is meant to show that the failure behaviour is
designed and tested, not left to chance.

Test references:
- `demo.sh N`: scene N of [`scripts/demo.sh`](../scripts/demo.sh); the run is logged in
  [`evidence/demo-run.log`](../evidence/demo-run.log).
- `vcadv Mx/Sx/Cx/Rx`: a check in [`tests/adv.c`](../tests/adv.c).
- `vccombo`: [`tests/combo.c`](../tests/combo.c).
- `vcfuzz Fx`: an invariant of the fuzzer in [`tests/fuzz.c`](../tests/fuzz.c).

## 1. Driver failures

| # | Failure mode | Effect if unhandled | Detection | Reaction | Evidence |
|---|---|---|---|---|---|
| D1 | Driver crashes (`SIGSEGV`) during a request | Applications lose their crypto service | The kernel closes the driver's channel; clients get `EBADF`/`ESRCH`; the supervisor sees the exit | The supervisor (or QNX SLM, `config/slm-vcrypto.xml`) restarts the driver. The plugin reconnects, re-creates its session from its key copy and retries the request; the CBC chaining state lives in the plugin, so it is not lost | `demo.sh 4`: 200/200 round trips, 0 failed; `demo.sh 7`: OTA install across two crashes, same SHA-256; `demo.sh 8`: the same under QNX SLM |
| D2 | Driver is killed (`SIGKILL`), no clean-up code runs | Device sessions of the dead instance stay allocated in the device | The new instance cannot know the old session ids | At start-up the new instance destroys all session ids the backend could have issued ("reclaimed N stale device session(s)") | `demo.sh 4` and `demo.sh 7`, log line `reclaimed 1 stale device session(s)` |
| D3 | Device does not complete a request | The dispatch thread blocks for ever; all clients hang | Timeout `-t` (default 5000 ms) on the completion wait | The ring state is unknown and a late DMA could corrupt the next request, so the driver exits on purpose. The supervisor starts a fresh instance, which resets the device. Clients see `ETIMEDOUT` once and reconnect | By design (`vcrypto_hw.c`); not injectable under QEMU |
| D4 | Device reports an error status for a request | Wrong or missing output | Status byte of the virtio-crypto request | The status is returned to the client in `hdr.status`; the error counter on the status page increments; the plugin returns a qcrypto error instead of data | `vcadv M2`, `M5` |
| D5 | Device forgets a session (`INVSESS`) | Requests fail although the client did nothing wrong | Status `VIRTIO_CRYPTO_INVSESS` | The plugin re-creates the session and retries once | `retryable()` in the plugin; exercised in `demo.sh 4` |
| D6 | Orderly shutdown (`SIGTERM`) while sessions exist | Device keeps sessions and DMA addresses of freed memory | `sigwait()` thread | Destroy every session, reset the device, turn off bus mastering, then free memory | `demo.sh 8`: `slmctl stop` removes `/dev/vcrypto`; used by every `dev.sh deploy` |
| D7 | Driver hard crash leaves DMA addresses in the device | A real device could write into memory that has been reused | Not detectable by the guest | QEMU completes requests synchronously, so the window does not exist there. On hardware the SMMU (`smmuman`) has to confine device DMA | Open point, see README Roadmap |
| D8 | A request arrives while `SIGTERM` shutdown is running | The dispatch thread writes into the bounce buffer that shutdown has just freed, and crashes on the way out | `vcrypto_hw_close()` sets `closing` under the device lock | Every device entry point checks `closing`, `broken` and the buffer under the lock and refuses with `EIO`; the queue rings are freed only after the device reset | Code review (`vcrypto_hw.c`, `usable()`); a narrow race, not injectable reliably |
| D9 | `InterruptWait()` fails permanently | The interrupt thread spins at FIFO priority 21 and starves normal threads | Return value other than `EINTR` | The interrupt thread logs and exits; completions are still found by the requester's 1 ms polling fallback | Code review (`vcrypto_hw.c`, `irq_thread()`) |

## 2. Client failures and hostile clients

| # | Failure mode | Effect if unhandled | Detection | Reaction | Evidence |
|---|---|---|---|---|---|
| C1 | Malformed request (length, IV size, key size, header vs. message size) | Out-of-bounds read or write in the driver | Every field is checked against the received message size before the device is touched | `EINVAL` / `EMSGSIZE`; the driver keeps running | `vcadv M1`–`M13` (54 checks) |
| C2 | Combine message (`_IO_COMBINE_FLAG`, e.g. `lseek` + `devctl`) | The devctl payload is not where the driver expects it: read/write past the receive buffer. This bug was real and is fixed | The devctl handler checks that the request is not part of a combine message | Rejected; driver alive | `vccombo 16`, `vccombo 4000`; `vcfuzz` sends random combine messages |
| C3 | Client uses another client's session id | Cross-client use of a key | Sessions are bound to the descriptor (OCB) that created them | `ENOENT` | `vcadv S3`, `S3b`, `S4` |
| C4 | Client exhausts device sessions | Other clients are denied service | Quotas: 64 sessions per descriptor and 64 per process; the device has 256 | `EAGAIN` for the hog; other processes still get sessions | `vcadv S5`, `S7` |
| C5 | Client dies or closes without destroying its sessions | Device sessions leak until the device is full | The kernel closes the OCB when the process dies | The driver destroys all sessions of that OCB | `vcadv S6`, `R1` (clients killed mid-request), `C3` |
| C6 | Unprivileged or read-only client | Unauthorised use of the device | Node mode `0660` plus the open mode of the descriptor | Users outside the driver's uid/gid get `EACCES` on open (POSIX permissions of the node); an `O_RDONLY` descriptor gets `EBADF` for every device request | `vcadv R3j`; `vcadv R4` shows the permitted uid can use it; `ls -l` in `demo.sh 1` |
| C7 | Many clients and threads in parallel | Data mix-up between requests | One request in flight per device; per-OCB state | Every result compared with OpenSSL | `vcadv C1`, `C2` |
| C8 | Arbitrary, random messages | Any unforeseen path: crash, hang, leak, wrong result | Fuzzer invariants | No crash or restart (F1, F3), no hang (10 s watchdog per message, F1), no session leak (F4), results stay correct during and after fuzzing (F2, F5) | `vcfuzz`, see below |

## 3. Plugin failures

| # | Failure mode | Effect if unhandled | Detection | Reaction | Evidence |
|---|---|---|---|---|---|
| P1 | Driver not running when the application starts | The application gets no cipher at all | `open("/dev/vcrypto")` fails in `plugin_init` | The plugin registers nothing; qcrypto falls through to the next plugin (OpenSSL) | Plugin code; README |
| P2 | Driver restarts while the application holds a context | The context's session id is stale | `EBADF`/`ESRCH`/`ENOENT` from `devctl` | Reconnect for up to 3 s and retry once. A failed request changes neither IV nor output, so the retry is safe | `demo.sh 4` |
| P3 | Key copy in the application process is unwanted | A memory dump of the application reveals the key for longer | – | Build option `PLUGIN_NO_KEY_CACHE=1`: no key copy. After a restart the next request fails with `QCRYPTO_R_EIO` and the application re-initialises with its key | Tested by hand: one `I/O error`, then the application continues |

## 4. Key material

| # | Failure mode | Effect if unhandled | Reaction | Evidence |
|---|---|---|---|---|
| K1 | Key or plaintext left in driver memory | Disclosure through a later request or a core dump | The bounce buffer and the receive buffer are wiped after every request, including error paths; the driver never stores a key | `main.c`, `vcrypto_hw.c` |
| K2 | Timing leak when the plugin compares keys | Key bits leak through timing | Constant-time comparison (`ct_equal`) | Plugin code |
| K3 | Keys pass through the guest at all | A compromised guest sees its keys | Not solvable within virtio-crypto today: sessions are created from raw keys. Needs key handles (spec extension or vendor service) | README Roadmap item 5 |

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
| A2 | Driver crash during the install | Transparent reconnect (P2); the result is checked by SHA-256 against the original | `demo.sh 7`: two crashes, identical SHA-256 |
| A3 | Install aborted half-way (error, power loss) | Output goes to `OUT.part` and is renamed to `OUT` only after the last block, so a half-written image never has the real name | `vcota.c` install path |
