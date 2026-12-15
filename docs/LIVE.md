# The live demo: one terminal, two minutes

```bash
scripts/dev.sh all      # build, copy to the running QNX target
scripts/live.sh         # the six acts, about two minutes
```

The top of the terminal is [`vctop`](../tools/vctop.c), a live view of the driver. The bottom
shows the commands of the scenario and their output while they run. Nothing is replayed: every
number is read from the running driver, four times a second, and every command line shown is
the line that runs.

<p align="center"><img src="img/live-act5.svg" alt="vctop during act 5: device READY, MSI-X with 2 vectors, 0 completions found by the watchdog; in the client table four ab-hoard processes are marked LIMITED at 1 of 1 sessions while vcdemo works at 545 requests per second; the events list shows the four limits; below, the commands of the scenario" width="820"></p>
<p align="center"><sub>One frame of the recorded session, 90 seconds in (act 5). The whole session plays in the
<a href="../README.md#see-it-run-one-terminal-two-minutes">README</a>.</sub></p>

## What is on the screen

| Line | Meaning | Where it comes from |
|---|---|---|
| title | the driver's process id, its uptime, and how many restarts `vctop` has seen; a red `DRIVER DOWN` with a running clock while `/dev/vcrypto` is gone | a new pid behind `/dev/vcrypto` |
| `DEVICE` | bus address, `READY` from the device's status word, the algorithms it offers, open device sessions, the device timeout, the start-up check | the virtio-crypto configuration space |
| `IRQ` | interrupt number, MSI-X or the line, the priority of the completion thread, configuration-change interrupts | [MSIX.md](MSIX.md) |
| `WORK` | requests and bytes per second over the last second, totals, device errors, and a history | counters in the driver |
| `DONE BY` | how each device request was found complete: woken by its interrupt, complete at once, found by the 100 ms lost-interrupt watchdog (red if not 0), by spinning (`-s`) | counted in `submit_and_wait()` |
| `MONITOR` | whether a monitor (the guard) is polling, silent, or silent with the fail-safe quota in force | `-G`, `-F` |
| clients | one row per client process: the priority it sent at → the priority the driver thread ran at, sessions held / the quota in force, request rate, totals, refused requests, state | the driver's per-client table |
| events | what changed between two snapshots: a restart with the measured gap, a client limited, refusals | computed by `vctop` |
| running | the last lines of the scenario's log | `-f FILE` |

States of a client: `ok`; `ok · monitor quota` (the guard gave this program a session quota of
its own, which is not a penalty); `LIMITED` (the guard flagged it: fewer sessions, a request
rate); `at fail-safe quota`; `device full (victim)` (refused because *others* filled the
device); `closed`. A program shown as `(exited)` came and went between two snapshots.

`vctop` is not privileged. It opens `/dev/vcrypto` read-only and issues one `devctl`,
`DCMD_VCRYPTO_WATCH`, per refresh. The driver answers it for root and for the monitor uid only
(the table shows other processes), never counts it as a monitor's poll, and changes no state
for it (`vcadv watch`: 5 checks). `vctop -1` prints one snapshot as plain text, for scripts.

## The six acts

| Act | What you see | What it shows |
|---|---|---|
| 1 | `pidin`: uid 100, the completion thread at priority 63; one ability not denied and locked: `interrupt` | The driver is an ordinary, unprivileged QNX process |
| 2 | 450 requests through the driver's own API match OpenSSL; 12 qcrypto checks; 16 `/dev/crypto` checks; stock `openssl enc -engine devcrypto` encrypts 3 MiB on the device, identical to software | Three doors to one device ([DEVCRYPTO.md](DEVCRYPTO.md)); the client table shows who is calling |
| 3 | Clients at priority 10, 30 and 50; the `PRIO` column shows `50→50`, `30→30`, `10→10`; `vcadv prio` measures it | Priority inheritance through QNX message passing |
| 4 | `SIGSEGV`, then `SIGKILL`, while a qcrypto client and a `/dev/crypto` client work; a red `DRIVER DOWN`, then "driver is back as pid ..., about 635 ms after ..."; both clients end with 0 failed | Microkernel fault isolation: a driver crash is a process restart |
| 5 | The guard (uid 101) limits four hoarding processes within seconds (`LIMITED`, red); a new client still passes its known-answer test; the model prints why; then the guard is killed and the driver applies its fail-safe quota by itself | Abuse inside the quotas is contained; the driver does not depend on the guard |
| 6 | Requests, errors (0), and how the completions arrived (0 by the watchdog) | No request failed, and no interrupt was lost |

Run single acts with `scripts/live.sh 4 5`. `scripts/live.sh top` shows only the live view, so
you can type your own commands in a second terminal (`ssh` to the target, `cd /tmp/vc`).
`VCLIVE_FAST=1 scripts/live.sh` shortens the pauses for a rehearsal. Where a step needs the
driver to be in a certain state (restarted, four clients limited, the monitor silent for 5 s),
the scenario waits for that state on the driver's status page, so the short pauses change the
length of the run and not its results.

## Requirements

- A running target with the project on it: `scripts/dev.sh all` (see the README, Quick start).
- A terminal of at least 100 × 34 characters with a UTF-8 font and ANSI colours (Windows
  Terminal, any Linux terminal). With fewer rows the client table and the log part get shorter
  (120 × 30 was tried). `vctop -a` draws with ASCII only.
- `scripts/live.sh` copies QNX's `devcrypto` service, its software plugin, the ioctl shim and
  the OpenSSL engine from your SDP to the target, and the guard's model from
  `evidence/vcguard/`. Without them acts 2 and 4 skip their `/dev/crypto` lines.
- The scenario stops a running driver, supervisor, guard and `devcrypto` (with this backend)
  on the target, starts its own, and stops them and removes its scratch files when it ends.

## What is real and what is staged

Real: QNX OS 8.0 in QEMU, the driver, the device (QEMU's virtio-crypto device, backed by
software crypto in QEMU), every command and every number. The crashes are real signals to the
real driver. The guard's model is the one in `evidence/vcguard/`.

Staged: the order of the commands and the pauses between them, so that a viewer can read.
One command is shown shortened: the `openssl` line runs with `LD_PRELOAD=libdevcr-ioctl.so.1`,
`OPENSSL_ENGINES`, a key and an IV that the line on the screen leaves out. The "firmware" is
3 MiB of random bytes. The four hoarding processes are the project's own abuse generator
(`vcabuse`), copied to the name `ab-hoard` so that the model has never seen the program.

## The recorded session, and how to check it

```bash
scripts/live.sh record                      # -> evidence/live-run.cast, evidence/live-run.log
node tests/check-live.cjs                   # needs only Node.js 20+
```

[`evidence/live-run.cast`](../evidence/live-run.cast) is one complete run: everything the
terminal received, with its timing (asciinema v2 format; `asciinema play` shows it, and so does
any web player for the format). [`evidence/live-run.log`](../evidence/live-run.log) is the
scenario's own log of the same run.

`tests/check-live.cjs` checks both. In the log: the six acts, each with its results. Then it
replays the recording on a small terminal model and reads the dashboard as a viewer would:
MSI-X in use, never a completion found by the watchdog, never a device error, two outages with
their measured gaps (635 ms and 457 ms in this run), every client row served at the priority
it sent at, four processes `LIMITED`, the fail-safe quota in force after the guard was killed,
and the dashboard's last request total equal to the log's. It also alters both files in 21
ways and expects each altered copy to be rejected.

The pictures come from the same file, with no other software:

```bash
node scripts/cast.cjs svg evidence/live-run.cast docs/img/live.svg --play --from 7 --watch "DRIVER DOWN"
node scripts/cast.cjs svg evidence/live-run.cast docs/img/live-act5.svg --at 90
```

The animated picture shows one frame per second of the recording (and the instant the driver
goes down), at the recording's own speed. The dashboard itself refreshes four times a second.

The video ([video/LIVE.md](../video/LIVE.md), `node video/live.js render`) and the gallery
picture (`node video/gallery.js`) are built from the same file.

## Limits

- The recorded run is one run on QNX OS 8.0 x86_64 in QEMU, made with `scripts/live.sh record`
  (no terminal: the scenario is told its size). The interactive path, `scripts/live.sh` over
  `ssh -t` in a terminal of 120 × 30 characters, was run on the same guest at its normal speed
  (2 min 10 s) and with `VCLIVE_FAST=1`: the same command lines as in the recording, every
  check passed, 0 errors, 0 completions found by the watchdog. Those runs are not stored.
- The AArch64 build of `vctop` compiles without warnings and was not run in this scenario
  (there is no MSI-X on virtio-mmio; the `IRQ` line then shows the interrupt line).
- Restart gaps depend on the supervisor and on QEMU; they are shown as measured, not promised.
  The recorded run saw 635 and 457 ms. Four later runs on the same kind of setup saw between
  0.4 and 1.3 s, the longer ones while other VMs shared the host.
  `vctop` notices an outage at its next look (four a second) and then looks every 25 ms, so
  the gap it shows can be up to a quarter of a second shorter than the real one.
- `vctop` shows what the driver reports. It reads no hardware and takes no measurements of
  QNX itself. The rates (`req/s`, `MiB/s`) are this driver's own counters over time, in an
  emulated VM; they say nothing about real hardware.
