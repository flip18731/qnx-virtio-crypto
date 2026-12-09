# Demo video script (< 3 min)

Record a terminal running `scripts/demo.sh <scene>` with a large font. Before recording,
make sure nothing on screen shows a licence key, serial number, e-mail address or home path.

| time | scene | on screen | voice-over (short) |
|---|---|---|---|
| 0:00–0:15 | title | README diagram | "QNX 8.0 has a crypto framework but no driver for virtio-crypto, the standard crypto device of every hypervisor. I wrote one." |
| 0:15–0:40 | `demo.sh 1` | `pci-tool` shows `1af4:1054`; `cat /dev/vcrypto` | "A user-space resource manager: libpci, DMA rings, interrupts. The device status is a file." |
| 0:40–1:05 | `demo.sh 2` | KAT PASS, 75/75 == OpenSSL | "NIST test vectors, plus random requests checked byte-for-byte against OpenSSL." |
| 1:05–1:40 | `demo.sh 3` | `qcrypto.conf`, 9× PASS | "Applications don't change. One line in qcrypto.conf sends a program to the device; everything else stays on OpenSSL. Same bytes out." |
| 1:40–2:25 | `demo.sh 4` | SEGV, KILL, 60/60 ok, restart #1/#2 | "This is why it's a QNX driver: I crash it twice while an app is encrypting. The microkernel cleans up, the supervisor restarts it, the plugin reconnects. Zero failed operations." |
| 2:25–2:50 | `demo.sh 5` | bench table, completion counters | "Under emulation the numbers are about the request path: a spin-then-sleep completion took it from 57 to over 5 000 requests per second." |
| 2:50–3:00 | outro | repo URL | "Apache-2.0, build in two commands. Next steps: multi-queue, AEAD and hash." |
