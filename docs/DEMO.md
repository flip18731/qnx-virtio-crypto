# Demo video script (< 3 min)

Record a terminal running `scripts/demo.sh <scene>` with a large font, and cut the waiting
time. Before recording, make sure nothing on screen shows a licence key, serial number,
e-mail address or home path.
Do not show or speak performance figures (throughput, latency, stall times): the QNX
non-commercial licence, s. 4.6(i), forbids publishing performance evaluations without
BlackBerry's written approval.

Structure: hook first (the crash during an OTA install), then what it is, then proof.
Scenes 4 and 5 are left out of the video; scenes 7 and 8 show the same things in a stronger
context. All nine scenes are in `evidence/demo-run.log`. Scene 9 (vcguard) needs a trained, sealed
model (`scripts/guard.sh data`, `train`, `ship`); in that run vcdemo lost a race against the
hoarders and 17 of its 300 round trips failed until they were contained (see docs/AI.md).

| time | scene | on screen | voice-over (short) |
|---|---|---|---|
| 0:00–0:15 | hook: `demo.sh 7` (excerpt) | `>>> slay -s SEGV`, `>>> slay -s KILL`, then two identical SHA-256 lines | "This car update was decrypted by a crypto driver that I killed twice while it was working. The update is still bit-exact." |
| 0:15–0:35 | title | README diagram | "Cars now run several operating systems in virtual machines on one chip. The standard way to give a VM crypto hardware is virtio-crypto. QNX 8.0 had no driver for it. I wrote one, plus a plugin for QNX's qcrypto library." |
| 0:35–0:55 | `demo.sh 1` | `pci-tool` shows `1af4:1054`; `ls -l /dev/vcrypto` (0660); `pidin` uid 100 | "A user-space resource manager: libpci, DMA rings, an interrupt thread. After start-up it drops root and keeps only two abilities." |
| 0:55–1:15 | `demo.sh 2`, `demo.sh 3` | KAT PASS, 75/75 == OpenSSL; `qcrypto.conf`, 12× PASS | "NIST vectors and random requests match OpenSSL byte for byte. Applications don't change: one line in qcrypto.conf sends a program to the device." |
| 1:15–1:50 | `demo.sh 7` | HMAC ok, progress, SEGV/KILL, "reclaimed stale session", equal SHA-256, then `REJECTED`, no file | "The use case: an OTA update. It's authenticated first, then decrypted on the device. The driver crashes twice; the microkernel cleans up, the new instance reclaims the old device sessions, the plugin reconnects. Same hash. And one flipped byte is rejected before anything is written." |
| 1:50–2:15 | `demo.sh 8` | SLM config, SEGV/KILL, `slm: ... terminated by uncaught signal`, 150/150, `slmctl stop` | "In a real system QNX's System Launch and Monitor starts the driver, restarts it, and stops it cleanly. There's also a mkqnximage option that builds it into an image." |
| 2:15–2:40 | `demo.sh 6`, then `docs/SAFETY.md` | 86 PASS, fuzzer F1–F5 PASS; scroll the failure-mode table | "Clients are untrusted: 86 adversarial checks and a million fuzzed messages, no crash, no leak, every result correct. Every failure mode is written down with the test that shows it." |
| 2:40–3:00 | outro | README roadmap | "Apache-2.0, build with three commands. virtio-mmio already runs on AArch64. Next: a QNX Hypervisor guest, SMMU, AES-GCM, and key handles so keys never leave the HSM." |
