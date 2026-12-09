# devc-vcrypto — a virtio-crypto driver and qcrypto plugin for QNX OS 8.0

**QNX Global Hackathon 2026 · Category 3: Drivers**

`devc-vcrypto` is a user-space QNX 8.0 driver for the
[virtio-crypto](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html) PCI device
(`1af4:1054`). It also adds `qcrypto-vcrypto.so`, a plugin for the QNX cryptography library.
The plugin lets *unmodified* qcrypto applications offload AES to the device. A single line in
`qcrypto.conf` chooses which programs use it.

```
 app (qcrypto API, unchanged)          app tagged "sw"
        │ qcrypto_cipher_request("aes-256-cbc", tag "hw")
        ▼                                     ▼
 libqcrypto ── qcrypto.conf: vcrypto tags=hw ─┴─ openssl-3 tags=*
        │
 qcrypto-vcrypto.so  (plugin, in the app's process)
        │ devctl(DCMD_VCRYPTO_CIPHER)  ◄── QNX message passing, the only link
        ▼
 devc-vcrypto  (resource manager, own process, /dev/vcrypto)
        │ split virtqueues, DMA bounce buffers, INTx + spin-poll completion
        ▼
 virtio-crypto PCI device  (QEMU cryptodev today; any virtio-crypto device / hypervisor)
```

## Why this is a QNX driver, not just a Linux port

| QNX feature | How it is used |
|---|---|
| **Resource manager** (`resmgr`/`iofunc`) | `/dev/vcrypto` serves a text status page via `read()` and sessions/cipher ops via `devctl()`. A custom OCB tracks each client's sessions. When a client closes or **dies**, the kernel closes its OCB and the driver destroys that client's device sessions. |
| **Message passing** | The plugin and the driver share no memory and no state. Requests, IVs and data travel in a single `MsgSend` (`devctl`), and the reply comes back with `MsgReplyv` (3 IOVs, no extra copy). |
| **Microkernel fault isolation** | Scene 4 of the demo: the driver is killed with `SIGSEGV`, then with `SIGKILL`, while an application encrypts. The supervisor restarts it and the plugin reconnects and re-keys transparently. **60/60 round trips ok, 0 failed.** |
| **libpci / pci-server** | `pci_device_find/attach(EXCLUSIVE)`, BAR mapping via `pci_device_map_as`, virtio vendor-capability walk via `pci_device_cfg_rd*`, bus mastering. |
| **Interrupts** | `InterruptAttachEvent` + `InterruptWait` in a dedicated thread, ISR-register acknowledge, `InterruptUnmask` (`_NTO_INTR_FLAGS_TRK_MSK`). |
| **Physical memory for DMA** | `mmap(MAP_PHYS|MAP_ANON)` + `mem_offset64()` for the rings and bounce buffers; key/plaintext buffers are wiped after each request. |
| **qcrypto plugin API** | `qcrypto_plugin_ops`, `register_algorithm()`, cipher ops `init/encrypt/decrypt/final`. Algorithms are registered only if the device advertises them in `cipher_algo_l`. |
| **qcrypto.conf tags** | Per-program routing: `vcrypto tags=hw` / `openssl-3 tags=*`. If the driver isn't running, the plugin registers nothing and qcrypto falls through to software. |
| **slog2, procmgr_daemon, ThreadCtl(IO_LEVEL)** | Standard QNX driver hygiene. |

## Results (QNX OS 8.0.0 x86_64 in QEMU, full log in [`evidence/demo-run.log`](evidence/demo-run.log))

- **NIST SP 800-38A** CBC-AES128/256 known-answer tests: PASS (ECB/CTR are skipped because the QEMU builtin backend only offers CBC).
- **Device == OpenSSL**: 75/75 random requests (1 B … 64 KiB, AES-128/192/256-CBC); decrypt(encrypt(x)) == x.
- **Through qcrypto**: 9/9 (3 key sizes × padding none/PKCS7/ISO 7816). The plugin's output is byte-identical to
  `qcrypto-openssl-3.so`, with random input sizes and odd chunking (1 B … 70 KB per update).
- **Crash recovery**: 2 driver crashes under load, 0 failed operations.
- **Throughput** (aes-128-cbc encrypt): see the honesty note below.

| request size | device req/s | device MB/s | guest software MB/s |
|---:|---:|---:|---:|
| 64 B | ~5 200–6 200 | 0.4 | 2.4 |
| 4 KiB | ~2 200–3 300 | 9–13 | 29 |
| 64 KiB | ~450–670 | 30–44 | 33–38 |

**How to read these numbers.** QEMU runs without KVM (TCG) on this machine. The "device" does
AES in the host process, and the "software" path runs emulated x86 code in the guest. These
numbers prove the request path is efficient. They are *not* a claim about real accelerator
silicon.

The interesting engineering result is the completion path. A pure *interrupt + sleep* design
reached **57 req/s**. A short post-kick spin-poll, with a fallback to the interrupt path,
reaches **~5 000+ req/s**. The status page shows the split (`completions: N by spin-poll, M
after sleep`).

## Build and run

Requirements:
- QNX SDP 8.0 (free non-commercial licence).
- QEMU ≥ 7 with `virtio-crypto-pci`.
- A QNX 8.0 x86_64 image made with `mkqnximage --type=qemu --arch=x86_64 --ssh-ident=<your key>.pub`. The stock image already contains `libqcrypto` and `qcrypto-openssl-3.so`.

```bash
# 1. boot QNX with a virtio-crypto device
scripts/start-qemu.sh ~/qnx-image                 # Linux (uses KVM if available)
# Windows: powershell -File scripts\start-qemu.ps1 -Image C:\path\to\qnx-image

# 2. build (qcc) and copy to the target, defaults: QNX_SDP=~/qnx800, ssh 127.0.0.1:2222
scripts/dev.sh build
scripts/dev.sh deploy

# 3. run the whole demo, or one scene (1-5)
scripts/demo.sh
```

On the target, by hand:

```sh
cd /tmp/vc
./devc-vcrypto                 # daemonizes; -d stays in foreground, -v verbose
cat /dev/vcrypto               # status page
./vctest kat | cross 25 | bench
LD_LIBRARY_PATH=/tmp/vc QCRYPTO_CONF=/tmp/vc/qcrypto.conf ./vcdemo check | bench | loop 60
```

To make the plugin system-wide, copy `qcrypto-vcrypto.so` next to the other qcrypto plugins
(`/lib/dll` or `/usr/lib`). Then add `vcrypto tags=<program names>` *above* the `*` line in
`/etc/qcrypto.conf`. The default tag of a program is its name.

## Repository layout

| path | what |
|---|---|
| `driver/` | `devc-vcrypto`. `virtio_pci.c`: virtio 1.x modern PCI transport and split virtqueue. `vcrypto_hw.c`: virtio-crypto protocol. `main.c`: resource manager. |
| `plugin/qcrypto_vcrypto.c` | qcrypto plugin, with reconnect after a driver restart |
| `include/vcrypto.h` | the devctl ABI between the driver and its clients |
| `tools/vctest.c` | KAT, OpenSSL cross-check and raw benchmark directly against `/dev/vcrypto` |
| `tools/vcdemo.c` | qcrypto-only application: hw/sw equivalence, benchmark and crash-loop |
| `scripts/` | build/deploy loop, QEMU launchers, restart supervisor, scripted demo |
| `docs/DEMO.md` | video script |
| `evidence/` | logs from the runs that back the numbers above |

## Limitations (honest list)

- Developed and tested only under QEMU, with no physical virtio-crypto hardware. The QEMU builtin
  backend offers AES-CBC only, so ECB/CTR/XTS paths exist in the driver but are untested on a device
  that offers them.
- One request in flight per device (the driver serialises on one data queue). Multiple
  queues and batching are the obvious next steps.
- INTx only (MSI-X BAR mapping fails in this setup and is skipped). The spin-poll makes this
  matter little for small requests.
- Cipher service only. Hash, MAC and AEAD are part of the virtio-crypto spec but not implemented yet.
- The supervisor is a 10-line shell loop. On a production system this is `slm` or a
  High Availability Manager entry.

## Licence

Apache-2.0, see [LICENSE](LICENSE). QNX, QNX SDP and the qcrypto library are © BlackBerry
Limited / QNX Software Systems and are not part of this repository.
