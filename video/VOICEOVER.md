# Voice-over script (English, 2:57)

This is the text for the earlier film. The live cut (2:38) has its own, shorter text in
[LIVE.md](LIVE.md).

One block per chapter of `video/out/vcrypto-demo.mp4`. Times are the chapter start and length
(from `node video/build.js still 0`). Word counts are sized for a calm pace of about 2.3 words
per second, so every block fits its chapter with a short pause at the end.

Rules kept from the video: no timing figures, no comparison with other software, only what the
recordings show.

| Time | Chapter | Length |
|---|---|---|
| 0:00 | Hook | 14.0 s |
| 0:14 | Intro | 5.0 s |
| 0:19 | Context | 11.0 s |
| 0:30 | 01 Driver | 13.2 s |
| 0:43 | 02 Correctness | 8.7 s |
| 0:52 | 03 qcrypto | 11.3 s |
| 1:03 | Under the hood | 12.0 s |
| 1:15 | 04 OTA | 24.1 s |
| 1:39 | 05 SLM | 18.3 s |
| 1:58 | 06 Robustness | 15.8 s |
| 2:13 | 07 vcguard | 19.2 s |
| 2:33 | 08 AArch64 | 15.0 s |
| 2:48 | Outro | 9.5 s |

---

**0:00 Hook (14 s, 30 words)**
> This is an over-the-air update being installed on QNX OS 8.0. While it runs, I kill the
> crypto driver. Twice. The update still finishes, and the installed image is bit-exact.

**0:14 Intro (5 s, 8 words)**
> This is devc-vcrypto: a virtio-crypto driver for QNX.

**0:19 Context (11 s, 24 words)**
> Cars run several operating systems as virtual machines. virtio-crypto is the
> standard way to share the host's crypto engine. QNX SDP 8.0 has no driver.

**0:30 Driver (13 s, 30 words)**
> The driver is an ordinary user-space process. It finds the device through libpci and
> publishes slash-dev-slash-vcrypto. It runs as an unprivileged user, and completed requests
> are signalled by interrupt.

**0:43 Correctness (9 s, 13 words)**
> First, correctness: the official NIST test vectors, then random requests checked against
> OpenSSL.

**0:52 qcrypto (11 s, 26 words)**
> Applications don't change. A plugin connects the driver to qcrypto, QNX's own crypto library.
> One line in qcrypto dot conf decides which programs use the device.

**1:03 Under the hood (12 s, 28 words)**
> Under the hood: after start-up, the driver drops every privilege except interrupts. And when
> the driver restarts, the plugin retries once, which is safe because nothing has changed.

**1:15 OTA (24 s, 54 words)**
> Now the real use case. The update image is authenticated with HMAC-SHA256 before anything is
> decrypted, then decrypted on the device. Midway, the driver crashes with SIGSEGV, and later
> it is killed with SIGKILL. Each time a fresh driver starts and the installer just continues.
> Same SHA-256 as the original. One flipped byte: rejected.

**1:39 SLM (18 s, 37 words)**
> In a production image, QNX's System Launch and Monitor starts the driver. I crash it again,
> with SIGSEGV and SIGKILL. SLM restarts it every time, and all 150 round trips are correct.
> Then slmctl stops it cleanly.

**1:58 Robustness (16 s, 36 words)**
> Every client is treated as hostile: malformed messages, session abuse, combine messages,
> quotas. Then a fuzzer. This run sends one hundred thousand random messages; a longer run sent
> one million. No crash, no hang, no leak.

**2:13 vcguard (19 s, 44 words)**
> An optional extra: vcguard learns normal use, on the QNX target. Without it, four processes
> hoard every session and a new client fails. With it, the hoarders lose their sessions and the
> client passes. It can only tighten limits, and every alert says why.

**2:33 AArch64 (15 s, 30 words)**
> The same driver also runs on Arm. QNX 8.0 for AArch64 has no PCI here, so the device sits on
> virtio-mmio. Only the transport layer changes. Same checks, same results.

**2:48 Outro (9.5 s, 18 words)**
> It's open source, with a step-by-step codelab. Next: the QNX Hypervisor, SMMU isolation and
> AES-GCM. Thanks for watching.

---

## Recording tips

- Record each block as its own take; it is easier to redo one sentence than the whole video.
- Speak a little slower than feels natural. If a block runs long, drop the last sentence
  rather than speed up.
- A phone in a quiet room with soft furniture (a wardrobe full of clothes works) is enough.
- Leave the on-screen captions as they are: the voice explains why it matters, the captions
  show the details.
