# vcrypto-qnx on AArch64 (QEMU `virt`, virtio-mmio)

The same driver source runs on QNX OS 8.0 for **AArch64**. There it talks to the
virtio-crypto device over the **virtio-mmio** transport, the transport AArch64 guests of
QNX Hypervisor usually get. Only the transport differs from x86_64. The virtqueues, the
crypto protocol, the resource manager, the plugin and the restart path are shared.

Evidence: [`evidence/aarch64-run.log`](../evidence/aarch64-run.log). It records every
demo scene except SLM (scene 8), on QNX 8.0 aarch64le in QEMU `virt` (cortex-a57, TCG).

## What changed for AArch64

| piece | change |
|---|---|
| `driver/virtio_pci.c` | Adds a second transport: virtio-mmio version 2 (virtio 1.2, 4.2). `virtio_mmio_find()` scans a window of mmio slots for the crypto device id (20). Reset, feature negotiation, queue setup, notify, interrupt ack and config generation each branch on the transport. The notify register on mmio needs 32-bit writes; the queue size is always written by the driver. |
| `driver/vcrypto_hw.c` | Uses transport-neutral helpers (`virtio_isr_ack`, `virtio_config_generation`, `virtio_devcfg`, `virtio_set_failed`) instead of PCI registers. |
| `driver/main.c` | Adds the `-M` option. `-M qemu-virt` is the QEMU `virt` window: 32 slots of 0x200 bytes at 0x0a000000, slot *n* on GIC SPI 16+*n* (QNX IRQ 48+*n*). Other boards pass `-M base,slots,stride,irq0`. The status page shows `virtio-mmio : <address>` instead of the PCI location. |
| `driver/virtio.h` | Already had the AArch64 barriers (`dmb oshst/oshld`, `dsb sy`) and uncached DMA memory. They are now exercised for the first time. |
| `scripts/vcrypto-supervise.sh` | Optional `VCRYPTO_RUNDIR` for the pid file. Driver options are passed through unchanged (`-M qemu-virt`). |
| `scripts/dev.sh` | `ARCH=aarch64le` builds and deploys the AArch64 binaries to an ssh target. |

The PCI path is unchanged for x86_64. The driver never probes mmio addresses unless `-M`
is given, because guessing physical addresses on unknown hardware is unsafe.

## Why virtio-mmio and not PCI on AArch64

QEMU `virt` also has a PCIe host bridge, and `virtio-crypto-pci` works there in principle.
This SDP gives no way to use it:

- `pci_hw-fdt.so` (package `com.qnx.qnx800.target.pci.hw.fdt`) loads, but rejects QEMU's
  generic ECAM host (`pci-host-ecam-generic`). The ECAM size reads as 0, no memory windows
  come from `ranges`, the IRQ table is empty, and the module returns `PCI_ERR_EINVAL`.
  This happens with and without `highmem=off`.
- No other aarch64 `pci_hw` module in the SDP matches QEMU `virt`.

virtio-mmio needs no PCI server at all. It is also what QNX itself uses for virtio
networking on this machine (`devs-vtnet_mmio.so`).

## The test image

The SDP needed `com.qnx.qnx800.target.qemuvirt` (for `startup-qemu-virt`), installed through
the QNX Software Center. The stock SDP has no aarch64 `devb-virtio`, so the mkqnximage
`qemu`/`aarch64le` image has no disk driver and boots without `/system`. Package
`com.qnx.qnx800.target.driver.virtio.devb` provides it, but this run was made without it.
The test image is therefore self-contained:

- [`config/aarch64/ifs_files.custom.in`](../config/aarch64/ifs_files.custom.in) puts the
  project binaries, `libqcrypto`, the OpenSSL plugin and the few tools the demo uses into
  the IFS.
- [`config/aarch64/vcrypto-ramdisk.sh`](../config/aarch64/vcrypto-ramdisk.sh) runs at boot.
  It starts `pipe` and `random`, creates a 128 MiB RAM disk (`devb-ram`, QNX6 with
  `sync=ignore`) at `/data`, and copies the binaries to `/tmp/vc`, the same directory as on
  x86_64.
- Without `/system` there is no sshd. The demo is driven over the serial console instead.

```bash
make ARCH=aarch64le
MKQNXIMAGE=mkqnximage scripts/mkimage-aarch64.sh ~/qnx-arm --ssh-ident=$HOME/.ssh/id_ed25519.pub
```

Boot it. On Windows:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start-qemu-aarch64.ps1 -Image C:\path\to\qnx-arm
```

On Linux or macOS, use the same QEMU arguments:

```bash
cd ~/qnx-arm && qemu-system-aarch64 -machine virt -cpu cortex-a57 -smp 2 -m 1G \
  -kernel output/ifs.bin -global virtio-mmio.force-legacy=false \
  -object cryptodev-backend-builtin,id=cryp0 -device virtio-crypto-device,cryptodev=cryp0 \
  -display none -monitor none \
  -chardev socket,id=ser0,host=127.0.0.1,port=4555,server=on,wait=off,logfile=output/qemu.out \
  -serial chardev:ser0
```

`-global virtio-mmio.force-legacy=false` matters. By default QEMU presents virtio-mmio
devices in the legacy (version 1) layout, which the driver refuses with a clear message.

Run the scenes:

```bash
scripts/demo-aarch64.sh        # scenes 1-7 over the serial console (127.0.0.1:4555)
scripts/demo-aarch64.sh 4      # one scene
```

On a full AArch64 image with sshd (for example, with `devb-virtio` installed), the normal
x86_64 workflow works too: `ARCH=aarch64le scripts/dev.sh all`, and the driver starts with
`-M qemu-virt`.

## Two devices and one running installer

The [paired-device experiment](PAIR.md) boots a separate diskless guest with two virtual
crypto devices. The first time through, leave the driver offline after the installer has
processed 2 MiB. The previous installation retains its digest. The second time through, the
supervisor alternates devices on restart. The guest uses the same destination and verifies
the new file against the source. Inspect [the recorded output](../evidence/pair-run.log)
or repeat the experiment with a fresh IFS from the current sources. Older images lack
`vcrypto-pair-test.sh`, the provider check and the paired supervisor.

## Limits of this port

- Tested only under QEMU TCG. The barriers and uncached DMA memory have not been tried on
  silicon.
- Only the QEMU `virt` window is built in. Other boards need their mmio base, stride and IRQ
  passed with `-M`; reading them from the device tree is future work.
- Scene 8 (SLM) has not been run on AArch64, because `slm` lives in `/system`, which this
  image does not have.
- Of five fuzzer runs on AArch64 during bring-up, one reported F1. Its 10 s per-message
  watchdog killed one fuzzer process, while F2–F5 passed and the driver neither crashed nor
  restarted. That run used an earlier version of the test image, while a second TCG VM was
  busy on the same host. The cause is not proven: it could be slow emulation or a real
  stall. A later review found that the fuzzer's oracle check let one 10 s alarm cover
  several messages, including closing descriptors that each destroy up to 64 device
  sessions. Every message now has its own alarm (`tests/fuzz.c`). The fixed-seed run in the
  evidence log and all later runs passed.
- DMA memory is mapped uncached on AArch64. That is safe on any platform, but slower than
  needed where the device is cache-coherent, as on QEMU `virt`. A coherent mode is future
  work.
- After start-up the driver keeps the I/O ability on AArch64 too, although only x86 needs
  it for PCI configuration ports. Dropping it there is untested and therefore not done yet.
