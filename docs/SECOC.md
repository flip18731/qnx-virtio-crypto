# The SecOC measurement series

Scene 10 of the demo shows two QNX guests acting as two ECUs: 300 frames, five attacks and
two driver crashes. This series measures the same setup at scale and in one run:

- 27,000 genuine frames and 2,500 attack frames;
- six send rates, an attack campaign that flips every bit of a frame, eight driver crashes and a
  5 s outage;
- the receiver at two priorities under load.

Every verdict of the receiver is scored against the sender's and the attacker's own records of
what they put on the bus.

| | Result |
|---|---|
| Device CMAC | RFC 4493 subkey and all four examples on both ECUs; 20,000 random messages, device CMAC == OpenSSL CMAC |
| Genuine frames | 27,000 sent, 26,956 accepted; in the fault run 1 dropped and 43 lost on the bus, none accepted unchecked |
| Attack frames | 2,500 sent, 2,496 received, all rejected |
| Every bit position | All 192 bits of a 24-byte frame flipped, each copy rejected |
| Wrong verdicts | 0 in all 11 runs: no genuine frame rejected, no attack frame accepted |
| Driver crashes | 5 on the receiver, 3 on the sender, with traffic and attacks: verification resumed after 0.6 to 0.9 s, the sender lost no frame |
| Priority | Under the same load, the receiver at priority 30 is verified in 1.1 ms (median) instead of 5.6 ms at priority 10 |

Evidence: [`evidence/secoc-series.log`](../evidence/secoc-series.log), recorded with
[`scripts/secoc-series.sh`](../scripts/secoc-series.sh) and checked with
`node tests/check-secoc.cjs`. The checker adds up every count across the sender, the attacker,
the receiver and the score, and rejects 16 altered copies of the transcript.

## How a verdict is scored

The frames, the receiver's rules and the limits of the demo are those of scene 10, described at
the top of [`tools/vcsecoc.c`](../tools/vcsecoc.c):

- Each frame is 24 bytes: a data id, up to 8 payload bytes, a 32-bit freshness counter, and an
  AES-CMAC truncated to 64 bits.
- The CMAC is computed on each ECU's own virtio-crypto device. The device does only AES-CBC, so
  `vcsecoc` composes CMAC (RFC 4493) from it in the client, through qcrypto with tag `hw`.
- The receiver parses strictly. It checks the MAC first and the freshness second; a frame that
  fails a check changes no state.
- If the device cannot be reached, the frame is dropped, never accepted unchecked.

Ground truth comes from outside the protocol:

- The sender (`vcsecoc bench-send`) records every frame it sends.
- The attacker (`vcsecoc campaign`) records every frame it sends, with its kind. It runs as
  uid 200 and cannot read the key file. It reads the bus through the sender's record.
- The receiver (`vcsecoc bench-recv`) writes each verdict with the frame it judged.

`vcsecoc score` matches every received frame by its bytes:

- The first arrival of a frame the sender sent is genuine.
- Every other frame is an attack, of the kind the attacker recorded. A second copy of a genuine
  frame is a replay.
- A wrong verdict is a genuine frame rejected or an attack frame accepted.
- A dropped frame (device unavailable) is counted on its own.
- A frame the sender sent that never arrived is lost on the bus.

The checker then requires the receiver's own counts and the score to describe the same frames.

How the times are measured:

- **Send schedule.** The sender sends on a fixed schedule. A late frame goes out at once and the
  schedule restarts from it, so a slow sender shows as a lower rate, never as a burst.
- **Verify time.** Measured on the receiver's own clock, from the moment the frame is read from
  the socket to the verdict: the CMAC on the device, through qcrypto and the plugin, and the
  comparison. The two guests' clocks are not synchronised, so there is no end-to-end time.

## Setup

- QEMU 11.1.0 with software emulation (TCG).
- Two QNX 8.0 x86_64 guests with 2 virtual CPUs and 512 MiB each. They were started as in
  [`scripts/start-ecu-pair.ps1`](../scripts/start-ecu-pair.ps1), but with `-m 512M` and
  `-accel tcg,tb-size=64`, to leave memory for the other VMs.
- Each guest has its own virtio-crypto device (QEMU's builtin backend), driven by
  `devc-vcrypto` with MSI-X under the restart supervisor.
- A QEMU `dgram` link between a second NIC in each guest plays the bus (UDP on the host).
- Two other virtual machines ran on the same host during the run.

The whole series ran once.

## 1. The device's CMAC

On both ECUs `vcsecoc selftest 10000`:

- the RFC 4493 subkey and the four RFC 4493 examples match;
- for 10,000 random keys and messages (0 to 64 bytes) the CMAC composed on the device equals
  OpenSSL's own CMAC, with 0 errors.

## 2. The send rate

2,000 frames per run, with no attacks and no faults; every run had 0 wrong verdicts.

| schedule | rate the sender reached | received and accepted | lost | MAC time at the sender, median / p99 | verify time at the receiver, median / p99 |
|---|---|---|---|---|---|
| 20 ms (50/s) | 49 frames/s | 2000 / 2000 | 0 | 827 / 12,364 µs | 759 / 11,273 µs |
| 10 ms (100/s) | 85 frames/s | 2000 / 2000 | 0 | 1,004 / 8,104 µs | 970 / 8,115 µs |
| 5 ms (200/s) | 129 frames/s | 2000 / 2000 | 0 | 782 / 6,227 µs | 755 / 5,245 µs |
| 2 ms (500/s) | 264 frames/s | 2000 / 2000 | 0 | 910 / 3,291 µs | 880 / 3,560 µs |
| 1 ms (1000/s) | 392 frames/s | 2000 / 2000 | 0 | 587 / 7,101 µs | 617 / 7,842 µs |
| 0.5 ms (2000/s) | 722 frames/s | 2000 / 2000 | 0 | 490 / 1,241 µs | 513 / 1,847 µs |

**The receiver kept up at every rate.** It accepted every frame at the rate the sender reached,
and none was lost.

**The sender set the pace, not the bus or the receiver.** It met its schedule only at 20 ms. Each
frame costs one CMAC on the device, about 0.5 to 1 ms here, plus stalls of the emulated CPUs
(see the p99). The 1 ms and 0.5 ms rows therefore show the sender's limit in this emulated VM,
722 frames/s, not a limit of the protocol.

## 3. The attack campaign

4,000 genuine frames, every 5 ms, and 2,000 attack frames, every 10 ms
([log](../evidence/secoc-series.log#L204-L232)). The attacker has no key. It sends six kinds in
a fixed rotation:

| kind | what the attacker sends | sent | received | rejected as |
|---|---|---|---|---|
| forge | the next freshness value, 250 km/h or full brake, a guessed MAC | 200 | 200 | bad MAC 200 |
| wrong key | the same, with a correct CMAC under the attacker's own key (a new key every 50 frames) | 200 | 200 | bad MAC 200 |
| bit flip | the newest frame on the bus with one bit flipped, position by position through all 192 bits | 800 | 800 | bad MAC 444, malformed 276, unknown id 80 |
| replay | an older frame from the bus, unchanged | 400 | 400 | replay 400 |
| malformed | a byte short, a byte long, an unknown version, payload length 9, an unused byte set | 200 | 200 | malformed 200 |
| unknown id | a well-formed frame with a data id the receiver does not serve | 200 | 200 | unknown id 200 |

- All 2,000 attack frames were rejected.
- All 4,000 genuine frames were accepted: attacks between them did not disturb the freshness
  counters.
- Every one of the 192 bit positions was flipped at least four times, and each copy was rejected.
  - A flipped bit in the version or in an unused payload byte makes the frame malformed. So do
    most flips in the length byte: a length above 8, or set bytes beyond the new length.
  - A flipped bit in the data id makes it an unknown id.
  - Anywhere else, the MAC check fails: in the payload, in a length that still parses, in the
    freshness value or in the MAC.

## 4. Driver crashes and an outage, with traffic and attacks

5,000 genuine frames, every 10 ms, and 500 attack frames, every 100 ms. Meanwhile:

- **ECU B, the receiver.** Its driver was crashed five times, 6.5 s apart (`SIGKILL` and
  `SIGSEGV` in turn). Then it was kept down for 5 s: supervisor and driver both stopped, then
  started again.
- **ECU A, the sender.** Its driver was killed three times, 8 s apart.

The kills are more than 5 s apart because the supervisor delays the restart of a driver that
ran for less than 5 s (1, 2, 4 ... s, against a crash loop). This series does not measure that
delay.

The receiver logs every verification that waited for the device
([log](../evidence/secoc-series.log#L245-L251)):

```text
RX     +2.994 s  0x102 brake   0 %     fv=128    ACCEPT after 859 ms (the driver was restarting)
RX     +9.651 s  0x101 speed   5 km/h  fv=366    ACCEPT after 732 ms (the driver was restarting)
RX    +16.298 s  0x101 speed  85 km/h  fv=608    ACCEPT after 913 ms (the driver was restarting)
RX    +22.913 s  0x102 brake   0 %     fv=884    ACCEPT after 799 ms (the driver was restarting)
RX    +29.539 s  0x101 speed  95 km/h  fv=1164   ACCEPT after 635 ms (the driver was restarting)
RX    +36.447 s  0x102 brake  80 %     fv=1461   DROP   crypto device unavailable for 4.3 s, not accepted
RX    +40.746 s  0x101 speed  25 km/h  fv=1462   ACCEPT after 1488 ms (the driver was restarting)
```

| | result |
|---|---|
| driver exits | ECU B 5, ECU A 3, as planned |
| sender | 5,000 frames sent, 0 not sent: each of its restarts was within the plugin's reconnect window |
| genuine frames | 4,956 accepted, 1 dropped, 43 lost on the bus |
| attack frames | 496 received, all rejected; 4 lost on the bus |
| wrong verdicts | 0 |

**Crashes.** After each crash of the receiver's driver, verification went on after 0.6 to 0.9 s.
The frames that arrived meanwhile waited in the socket and were verified afterwards.

**The outage.**

- The one frame being verified waited 4.3 s for the device and was dropped.
- The following frames waited in the socket until the device came back.
- The socket holds frames only up to its buffer (1 MiB was requested). 43 genuine and 4 attack
  frames did not fit while the receiver waited for the device, and were lost. The log does not
  say in which of the waits each was lost.
- None of them was accepted unchecked.

## 5. Priority under load

On ECU B, four clients at priority 10 sent 64 KiB requests to the same device for 16 s, without
pause. Meanwhile 2,000 frames arrived, every 5 ms, and every one was accepted in each run.

| receiver | driver | verify time, median / p99 / max | load requests in 16 s |
|---|---|---|---|
| priority 10 (as the load) | one request at a time | 5,616 / 11,606 / 37,401 µs | 9,845 |
| priority 30 | one request at a time | 1,121 / 4,330 / 19,155 µs | 9,681 |
| priority 30 | `-q 4` | 1,893 / 4,954 / 34,195 µs | 13,217 |
| (no load, from part 2, 5 ms) | one request at a time | 755 / 5,245 / 11,432 µs | – |

**Priority decides.** Under the same load, the receiver at priority 30 was verified 5 times
faster (median) than at priority 10.

- QNX hands waiting messages to the driver in priority order, and the driver serves each request
  at its client's priority.
- At priority 10 the receiver queues behind the four load clients' 64 KiB requests.
- At priority 30 it is taken next, and waits mainly for the request already in the device.

**`-q 4` trades a little latency for throughput.**

- The load got 37 % more requests through (13,217 instead of 9,681).
- The receiver's median rose from 1.1 to 1.9 ms: up to three requests can be in the device ahead
  of it ([INFLIGHT.md](INFLIGHT.md)).
- One request at a time remains the default.

## Limits

- This is a demo, not AUTOSAR SecOC:
  - the freshness value is sent in full, kept in memory and never resynchronised;
  - the MAC is 64 bits;
  - the key is a file in each guest;
  - UDP between two QEMU guests is not CAN.
- The attacker reads the bus through the sender's record, not by listening to the link.
- 400 forged and wrong-key frames test the receiver's checks. They do not test the strength of a
  64-bit MAC, which a guess passes with probability 2^-64 per frame.
- The series ran once, on one host, in an emulated VM with other VMs running. All times vary
  between runs, and none of them is a QNX or hardware figure.
- There is no end-to-end latency: the guests' clocks are not synchronised. The verify time leaves
  out the bus and the wait in the socket.
- During an outage the receiver tries to verify each frame in turn, and each try waits for the
  plugin's reconnect window before the frame is dropped. A receiver that must keep up with the
  bus during an outage would drop at once while the device is known to be down. That is not
  implemented, and it is why frames were lost in part 4.
- Run on x86_64 only.

## Reproduce

Needs QNX SDP 8.0, QEMU 11.1 or earlier (QEMU deprecated its virtio-crypto device in 11.2), and
the x86_64 image from `mkqnximage`.

The launcher gives each guest 1 GiB; the series itself ran with 512 MiB (see Setup).

```sh
powershell -ExecutionPolicy Bypass -File scripts\start-ecu-pair.ps1 -Image C:\path\to\qemu-x86_64
bash scripts/demo-ecu.sh setup      # build, deploy to both ECUs, bus addresses, one shared key
bash scripts/secoc-series.sh > secoc-series.log 2>&1
node tests/check-secoc.cjs secoc-series.log
```
