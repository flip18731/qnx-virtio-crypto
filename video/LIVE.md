# The live-session video (2:38)

`video/out/vcrypto-live.mp4` shows one recorded terminal session on QNX OS 8.0,
[`evidence/live-run.cast`](../evidence/live-run.cast), at its own speed and unedited, with a
column on the right that says what to look at. Two cards come before it and two after.

```bash
node video/live.js still 0 26 75.6 100 118      # previews: video/out/live-still-<seconds>.png
node video/live.js render                       # video/out/vcrypto-live.webm, about 5 minutes
powershell -ExecutionPolicy Bypass -File video\to-mp4.ps1 -In video\out\vcrypto-live.webm -Out video\out\vcrypto-live.mp4
```

It needs Google Chrome and Node.js 20+, nothing else. The MP4 has no sound track.

## What is real in it

- The terminal is a replay of the recording, cell by cell ([`video/term.js`](term.js) is the
  terminal model; the same one checks the recording in `tests/check-live.cjs`). No frame of it
  is drawn by hand, sped up or cut. The clock under the progress bar is the recording's time.
- The blue outlines are found by searching the replayed screen for a text (for example
  `LIMITED`), so they cannot point at something that is not there.
- Every number on the cards is read from the evidence files when the video is built, after
  `tests/check-live.cjs`, `tests/check-msix.cjs` and `tests/check-demo.cjs` have passed on
  them. The build stops if one of them fails. The three lines on the first card are cut from
  `evidence/resilience-recheck.log`.
- Added by the renderer: the window frame, the right-hand column, the progress bar, the cards.

## Timeline

| Video | Recording | What | Length |
|---|---|---|---|
| 0:00 | | Card: 100 driver exits and one wrong answer in one update, same SHA-256 | 11.0 s |
| 0:11 | | Card: what the next two minutes are | 6.5 s |
| 0:18 | 0:05 | The terminal starts; act 1, an ordinary process | 13.0 s |
| 0:30 | 0:18 | Act 2, three ways in | 21.3 s |
| 0:52 | 0:39 | Act 3, priority inheritance | 18.3 s |
| 1:10 | 0:58 | Act 4, the driver is killed twice (`DRIVER DOWN` at 1:15) | 22.7 s |
| 1:33 | 1:20 | Act 5, the guard (limits at 1:38), then no guard (fail-safe at 1:57) | 33.5 s |
| 2:06 | 1:54 | Act 6, the totals | 11.5 s |
| 2:18 | | Card: the session in numbers | 11.0 s |
| 2:29 | | Card: tested and not tested, the repository | 9.5 s |

`node video/live.js still 0` prints these times for the recording in use.

## A voice for it (optional)

The video explains itself without sound. If you record a voice, one block per part, at a calm
pace of about 2.3 words a second:

**0:00 (11 s)**
> I made a crypto driver exit a hundred times during one update. Then a second device lied
> about its result. The installed image still matched the source.

**0:11 (6 s)**
> This is the driver underneath, on QNX OS 8. One terminal, recorded once, unedited.

**0:18 Act 1 (12 s)**
> The driver is an ordinary process. It runs as user one hundred, not root, and it has kept a
> single ability: its interrupt.

**0:30 Act 2 (21 s)**
> There are three ways in. The driver's own interface, checked against OpenSSL. QNX's crypto
> library, qcrypto. And slash dev slash crypto: here stock OpenSSL encrypts three megabytes on
> the device, and the result is identical to software.

**0:52 Act 3 (18 s)**
> Now three clients, at priorities ten, thirty and fifty. Watch the priority column: sent at
> fifty, served at fifty. QNX message passing moves the driver's thread to the priority of the
> client it works for.

**1:10 Act 4 (22 s)**
> Now I kill the driver while two clients are working. A segmentation fault: driver down. On
> QNX that is one process. A new one takes over after 635 milliseconds and reclaims the old
> sessions. Then SIGKILL. Both clients finish with zero failed operations.

**1:33 Act 5 (33 s)**
> Four processes now take every session they can get. A small learned guard, running as its
> own unprivileged user, notices and limits them: one session each. A new client still passes
> its test, and the model says why it decided. Then I kill the guard itself. After five seconds
> of silence the driver applies its own fail-safe quota. It never depends on the guard.

**2:06 Act 6 (11 s)**
> The totals: no errors, and not one completion had to be found by the watchdog. Every
> interrupt arrived.

**2:18 (11 s)**
> Almost twenty-four thousand requests, three driver processes, two crashes, zero failed
> operations. The recording is in the repository, with a script that checks it.

**2:29 (9 s)**
> Tested in QEMU, on x86 and Arm; not yet on hardware. It is open source, with a step-by-step
> codelab. Thanks for watching.

The rules of the earlier film still hold: no timing claims beyond what the screen shows, no
comparison with other software.

## Or record your own screen

The scenario is the same when you run it yourself, so a screen recording of a real terminal
works too:

1. Boot the target and run `scripts/dev.sh all`.
2. Open a terminal of at least 100 × 34 characters (Windows Terminal, maximised, font size
   about 14 on a 1920 × 1080 screen).
3. Start the screen recorder (on Windows: `Win+Alt+R`, or OBS).
4. Run `scripts/live.sh`. It takes two minutes and ends by itself.
5. Stop the recorder.

`VCLIVE_FAST=1 scripts/live.sh` is a rehearsal with short pauses. `scripts/live.sh record`
writes a new `evidence/live-run.cast`; check it with `node tests/check-live.cjs`, then
`node video/live.js render` builds this video from it.

## The earlier film

`node video/build.js render` still builds the first film (2:57, `vcrypto-demo.mp4`, voice-over
in [VOICEOVER.md](VOICEOVER.md)) from the scripted scenes of 11 Dec. It predates MSI-X,
`/dev/crypto` and the live view.
