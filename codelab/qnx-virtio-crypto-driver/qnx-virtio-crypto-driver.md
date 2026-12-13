id: qnx-virtio-crypto-driver
title: Build, read and crash an interrupt-driven virtio driver on QNX OS 8.0
summary: Build, run and read a real QNX 8.0 device driver for QEMU's virtio-crypto device: libpci, DMA memory, a virtqueue, an interrupt thread, a resource manager, least privilege and crash recovery.
categories: Drivers & Hardware
tags: intermediate
platforms: QEMU, Windows, Linux
published: 2026-12-11
status: published
authors: flip18731
feedback_link: https://github.com/qnx/codelabs/issues


# Build, read and crash an interrupt-driven virtio driver on QNX OS 8.0

## Overview
Duration: 2:00

In this codelab you build and run `devc-vcrypto`, a QNX OS 8.0 device driver for the
virtio-crypto device that QEMU emulates, so you need no special hardware. Then you read the
driver step by step, in the order a driver needs its pieces, and check each piece on the
running system. At the end you kill the driver in the middle of a request and watch the
application keep going.

### What you'll learn
* How a QNX driver finds and owns a PCI device with `libpci`
* How to get DMA memory with `mmap(MAP_PHYS)` and `mem_offset64()`
* How a split virtqueue works, and which memory barriers it needs
* How to handle interrupts in an interrupt service thread with `InterruptAttachThread()` / `InterruptWait()`
* How to publish a `/dev` node as a resource manager with per-client state
* How priority inheritance through message passing looks in a driver
* How to drop privileges with `procmgr_ability()`
* How to make a driver restartable and test it by crashing it

### What you'll need
* QNX Software Development Platform 8.0 with a free non-commercial licence. See
  [https://www.qnx.com/getqnx](https://www.qnx.com/getqnx).
* QEMU 7 or newer with the `virtio-crypto-pci` device (part of the standard QEMU build).
* A host with a bash shell: Linux, or Windows with Git Bash.
* An ssh key pair (`ssh-keygen -t ed25519`).
* About 90 minutes.

### How this codelab was tested

| | |
|---|---|
| QNX | QNX SDP 8.0, target QNX OS 8.0.0 x86_64 (`uname -a`: `QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`) |
| Target | QEMU 11.1.0, `qemu-system-x86_64`, TCG, 2 CPUs, 1 GB |
| Host | Windows 11 with Git Bash and PowerShell |
| Toolchain | `qcc -Vgcc_ntox86_64` from the SDP, GNU make from the SDP |

Every command in this codelab was run from scratch on that setup on 11 Dec 2026, and every
"expected output" block is copied from that run. Process ids, times and counters will differ
on your machine. The Linux commands are given for completeness; I did not run them.

---

## Get the code and set up the shell
Duration: 5:00

Clone the repository:

```bash
git clone https://github.com/flip18731/qnx-virtio-crypto.git
cd qnx-virtio-crypto
```

The helper scripts find the SDP and the target through a few variables, with these defaults
(see `scripts/env.sh`):

| Variable | Default | Meaning |
|---|---|---|
| `QNX_SDP` | `~/qnx800` | where QNX SDP 8.0 is installed |
| `QNX_SSH_HOST`, `QNX_SSH_PORT` | `127.0.0.1`, `2222` | the target's ssh, forwarded by QEMU |
| `QNX_SSH_KEY` | `~/.ssh/id_ed25519` | your private key; its public half goes into the image |
| `TARGET_DIR` | `/tmp/vc` | where the binaries go on the target |

If your SDP is somewhere else, set it once per shell:

```bash
export QNX_SDP=/path/to/qnx800
```

On Linux, `scripts/env.sh` sources `qnxsdp-env.sh` for you. On Windows in Git Bash it sets
`QNX_HOST`, `QNX_TARGET` and `PATH` itself, because `qnxsdp-env.sh` assumes a Linux host.

> aside negative
>
> On Windows, use Git Bash's `ssh` and `scp` (`/usr/bin/ssh`). The scripts do this
> automatically. Windows OpenSSH on ARM64 fails against the QNX sshd with `Corrupted MAC on input`.

---

## Build a QNX 8.0 image and boot it with a virtio-crypto device
Duration: 10:00

### Build the image

`mkqnximage` builds a ready-to-boot QEMU image. It already contains everything this codelab
uses on the target: `pci-server`, `pci-tool`, `slog2info`, QNX's crypto library `libqcrypto`
and its OpenSSL plugin.

First load the SDP environment into your shell, so that `mkqnximage` and `qcc` are found.
Linux: `source ~/qnx800/qnxsdp-env.sh`. Windows, in Git Bash from the repository:
`source scripts/env.sh`.

```bash
mkdir -p ~/qnx-image && cd ~/qnx-image
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=$HOME/.ssh/id_ed25519.pub
cd -
```

Expected output (end):

```
Generating ifs . . .
Building boot partition . . .
Building disk . . .
Target type: qemu
Architecture: x86_64
```

The image is in `~/qnx-image/output` (`ifs.bin`, `disk-qemu.vmdk`).

> aside negative
>
> The test host for this codelab is a Windows-on-ARM laptop, where the bash that ships with the
> SDP does not run `mkqnximage` under x64 emulation. A copy of `mkqnximage` was run with Git Bash
> instead. On a
> regular x86_64 Linux or Windows host, run `mkqnximage` as shown in its
> [documentation](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html).

### Boot it with a virtio-crypto device

The important part is two extra QEMU arguments: a crypto backend inside QEMU, and the
virtio-crypto PCI device that exposes it to the guest.

```
-object cryptodev-backend-builtin,id=cryp0
-device virtio-crypto-pci,cryptodev=cryp0
```

The repository has a start script that adds them, plus networking with ssh forwarded to
port 2222.

Windows (PowerShell), waits until QNX has booted:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start-qemu.ps1 -Image $HOME\qnx-image
```

If QEMU is not in `C:\Program Files\qemu`, add `-Qemu <path to qemu-system-x86_64.exe>`.

Expected output:

```
QNX booted after 5 s (QEMU pid 30916)
```

Linux (foreground with the serial console; use a second terminal for the next steps):

```bash
scripts/start-qemu.sh ~/qnx-image
```

### Find the device

Log in and look for the device. Virtio's PCI vendor id is `1af4`. Virtio 1.x devices use
device id `0x1040 + type`, and crypto is type 20, so the device id is `1054`:

```bash
ssh -p 2222 root@127.0.0.1
```

```
# uname -a
QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
# pci-tool -v | grep -i -B1 -A2 1054
B000:D05:F00 @ idx 7
	vid/did: 1af4/1054
		Red Hat, Inc., Virtio 1.0 crypto
	class/subclass/reg: 00/ff/00
```

**Checkpoint:** `uname` reports `8.0.0` and the device is listed.

---

## Build the driver and copy it to the target
Duration: 5:00

In the repository on the host:

```bash
scripts/dev.sh build
scripts/dev.sh deploy
```

`build` runs `make`, which calls `qcc` for each program. Expected output (compiler flags
shortened to `...`):

```
mkdir -p build/x86_64
qcc -Vgcc_ntox86_64 ...  -o build/x86_64/devc-vcrypto driver/main.c driver/vcrypto_hw.c driver/virtio_pci.c driver/startup_test.c -lpci -lslog2
qcc -Vgcc_ntox86_64 ...  -o build/x86_64/vctest tools/vctest.c -lcrypto
qcc -Vgcc_ntox86_64 ...   -shared -fPIC -o build/x86_64/qcrypto-vcrypto.so plugin/qcrypto_vcrypto.c -Wl,--whole-archive -lqcrypto_pluginS -Wl,--no-whole-archive -lqcrypto
qcc -Vgcc_ntox86_64 ...  -o build/x86_64/vcdemo tools/vcdemo.c -lqcrypto
qcc -Vgcc_ntox86_64 ...  -Iinclude -o build/x86_64/vcadv tests/adv.c -lcrypto
qcc -Vgcc_ntox86_64 ...  -Iinclude -o build/x86_64/vccombo tests/combo.c -lcrypto
qcc -Vgcc_ntox86_64 ...  -Iinclude -o build/x86_64/vcfuzz tests/fuzz.c -lcrypto
qcc -Vgcc_ntox86_64 ...  -o build/x86_64/vcota tools/vcota.c tools/vcota2.c -lqcrypto -lcrypto
qcc -Vgcc_ntox86_64 ...  -Iinclude -o build/x86_64/vcguard tools/vcguard.c -lm
qcc -Vgcc_ntox86_64 ...  -Iinclude -o build/x86_64/vcabuse tests/abuse.c
```

The flags are `-O2 -Wall -Wextra -Wshadow -Werror=implicit-function-declaration
-fstack-protector-strong`, and the build has no warnings. `deploy` prints nothing when it
works; it copies the ten programs, a `qcrypto.conf` and a small supervisor script to
`/tmp/vc` on the target:

```
# ls /tmp/vc
devc-vcrypto
qcrypto-vcrypto.so
qcrypto.conf
vcabuse
vcadv
vccombo
vcdemo
vcfuzz
vcguard
vcota
vcrypto-supervise.sh
vctest
```

You will use six of them: `devc-vcrypto` (the driver), `vctest` (known-answer tests and a
cross-check against OpenSSL), `vcdemo` (an ordinary qcrypto application), and `vcadv`,
`vccombo` and `vcfuzz` (hostile clients). `/tmp` is in RAM on this image: after a reboot, deploy again.

---

## Start the driver and read its status page
Duration: 5:00

On the target:

```
# cd /tmp/vc
# ./devc-vcrypto -U 100:100 -G 101
# cat /dev/vcrypto
devc-vcrypto: virtio-crypto driver for QNX OS 8.0
pci            : B0:D5:F0 (1af4:1054) irq 10 (interrupt service thread)
device status  : ready
services       : 0x7 (cipher)
cipher algos   : aes-cbc 
max key / req  : 64 bytes / 65536 bytes (device: 1048576)
sessions open  : 0
requests       : 0
bytes          : 0
errors         : 0
interrupts     : 253
completions    : 3 at once, 253 woken by interrupt, 0 by the lost-interrupt watchdog, 0 by spin (-s)
clients        : 1 tracked, 0 limited by a monitor, 0 under a learned quota, 0 untracked opens
monitor        : none, model version >= 0
uptime         : 2 s
```

The driver daemonizes. `-U 100:100` makes it drop from root to uid 100 after start-up, and
`-G 101` names a uid that may read client statistics (not needed here). `./devc-vcrypto -h`
prints all options (after an "illegal option -- h" line).

The status page already tells you a lot:
* the device found on PCI bus 0, device 5, and its interrupt line;
* the algorithms the device offers: QEMU's builtin backend offers AES-CBC only;
* how each completion was found. Even before you ran anything there are 253: at start-up
  the driver cleans up device sessions a crashed predecessor might have left (you will see
  why later).

The driver also logs to `slog2`:

```
# slog2info | grep -i vcrypto | tail -5
Dec 11 16:05:31.386           devc_vcrypto.1126421              vcrypto      0  BAR4: phys 0xfe008000 size 0x4000
Dec 11 16:05:31.387           devc_vcrypto.1126421              vcrypto      0  virtio-crypto at B0:D5:F0
Dec 11 16:05:31.387           devc_vcrypto.1126421              vcrypto      0  status=1 dataqueues=1 services=0x7 cipher_algos=0x0:8 maxkey=64
Dec 11 16:05:31.390           devc_vcrypto.1126421              vcrypto      0  attached to IRQ 10
Dec 11 16:05:31.419           devc_vcrypto.1126421              vcrypto      0  ready: /dev/vcrypto (mode 660, uid 100, gid 100)
```

Check that the device works, with the NIST SP 800-38A test vectors and 75 random requests
compared with OpenSSL:

```
# ./vctest kat
[SKIP] F.1.1 ECB-AES128  algorithm not offered by this device
[PASS] F.2.1 CBC-AES128  encrypt ok, decrypt ok
[PASS] F.2.5 CBC-AES256  encrypt ok, decrypt ok
[SKIP] F.5.1 CTR-AES128  algorithm not offered by this device
KAT: 0 failed
# ./vctest cross 25 | tail -4
[PASS] aes-256-cbc  25/25 random requests: device == OpenSSL, decrypt(encrypt(x)) == x
[SKIP] aes-128-ctr  not offered by the device
[SKIP] aes-256-ctr  not offered by the device
cross-check: 0/75 requests failed
```

**Checkpoint:** `device status : ready` and `KAT: 0 failed`.

Now that it works, the next steps show how each part of it is built. The excerpts are from
the repository, shortened where marked with `…`.

---

## Find and own the device with libpci
Duration: 5:00

**Goal:** exclusive ownership of the device through `pci-server`.

```c
/* driver/virtio_pci.c, virtio_pci_find() */
vp->bdf = pci_device_find(idx, VIRTIO_VENDOR, did, PCI_CCODE_ANY);
…
vp->hdl = pci_device_attach(vp->bdf, pci_attachFlags_EXCLUSIVE_OWNER, &err);
if (vp->hdl == NULL) {
    log_err("pci_device_attach failed: %s", pci_strerror(err));
    …
```

`EXCLUSIVE_OWNER` makes a second driver instance fail cleanly instead of sharing the device.
Try it while the driver runs (`-d` keeps it in the foreground, `-v` logs to the terminal):

```
# ./devc-vcrypto -d -v; echo exit $?
devc-vcrypto: error: pci_device_attach failed: Device Has Already Been Exclusively Attached [(PCI_ERR_ATTACH_EXCLUSIVE)]
devc-vcrypto: error: cannot initialise virtio-crypto device #0: Resource busy
exit 1
```

### Map the BARs and find the virtio structures

A modern virtio PCI device has no fixed register layout. It lists its register blocks as
*vendor capabilities* in PCI configuration space (virtio specification, section 4.1.4):
common config, notify, ISR status and device config. Each points into a BAR.

```c
/* map every memory BAR (shortened) */
pci_device_read_ba(vp->hdl, &nba, ba, pci_reqType_e_UNSPECIFIED);
…
if (pci_device_map_as(vp->hdl, &ba[i], &xl) != PCI_ERR_OK) { … }
void *va = mmap_device_memory(NULL, xl.size, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, xl.addr);

/* walk the capability list */
pci_device_cfg_rd8(vp->bdf, PCI_CAP_PTR, &ptr);
ptr &= 0xfcu;                               /* the low two bits are reserved */
int guard = 48;
while (ptr != 0 && guard-- > 0) {
    pci_device_cfg_rd8(vp->bdf, ptr, &id);
    pci_device_cfg_rd8(vp->bdf, ptr + 1, &next);
    if (id == PCI_CAPID_VNDR) {
        pci_device_cfg_rd8(vp->bdf, ptr + 3, &cfg_type);
        pci_device_cfg_rd8(vp->bdf, ptr + 4, &bar);
        pci_device_cfg_rd32(vp->bdf, ptr + 8, &off);
        pci_device_cfg_rd32(vp->bdf, ptr + 12, &len);
        uint8_t *base = (bar < 6) ? vp->bar_va[bar] : NULL;
        if (base != NULL && (uint64_t)off + len <= vp->bar_size[bar]) {
            switch (cfg_type) {
            case VIRTIO_PCI_CAP_COMMON_CFG: … vp->common = (void *)(base + off); break;
            …
```

Two details matter:
* The `guard` counter stops a malformed, looping capability list.
* `off + len` is checked against the BAR size before it is used. The device is not trusted
  to describe itself correctly.

Finally, turn on memory decoding and bus mastering, which lets the device do DMA:

```c
pci_device_read_cmd(vp->bdf, &cmd);
cmd = (pci_cmd_t)((cmd | PCI_CMD_MEM | PCI_CMD_BUSMASTER) & ~PCI_CMD_INTX_DIS);
pci_device_write_cmd(vp->hdl, cmd, NULL);
```

Bus mastering must be turned **off** again on shutdown, before the memory it points to is
freed (`virtio_pci_release()`). Link with `-lpci`.

---

## Get DMA memory and drive a virtqueue
Duration: 10:00

### Physically contiguous memory

**Goal:** memory the device can read and write, and its physical address.

```c
/* driver/virtio_pci.c, dma_alloc() */
/* MAP_PHYS|MAP_ANON gives physically contiguous RAM (needs PROCMGR_AID_MEM_PHYS) */
#if defined(__x86_64__)
    const int prot = PROT_READ | PROT_WRITE;                   /* PCI DMA is cache-coherent on x86 */
#else
    const int prot = PROT_READ | PROT_WRITE | PROT_NOCACHE;    /* no snooping guarantee: uncached */
#endif
    void *va = mmap(NULL, size, prot, MAP_PHYS | MAP_ANON | MAP_SHARED, NOFD, 0);
    …
    off64_t pa;
    size_t contig = 0;
    if (mem_offset64(va, NOFD, size, &pa, &contig) == -1 || contig < size) { … }
```

`mem_offset64()` returns the physical address the device needs. Check `contig`: if it is
smaller than the size, the buffer is not contiguous and the device would write past it.

### A split virtqueue

A split virtqueue is three arrays shared with the device: descriptors, the *available* ring
(driver to device) and the *used* ring (device to driver). This driver keeps one request in
flight per queue, so a descriptor chain always starts at descriptor 0:

```c
/* driver/virtio_pci.c, vq_submit() */
for (unsigned i = 0; i < nsegs; i++) {
    struct vring_desc *d = &vq->desc[i];
    d->addr  = segs[i].pa;
    d->len   = segs[i].len;
    d->flags = (uint16_t)((segs[i].device_writes ? VRING_DESC_F_WRITE : 0) |
                          (i + 1 < nsegs ? VRING_DESC_F_NEXT : 0));
    d->next  = (uint16_t)(i + 1 < nsegs ? i + 1 : 0);
}
vq->avail_ring[vq->avail_shadow % vq->size] = 0;   /* head descriptor */
vio_wmb();                                         /* descriptors before avail idx */
vq->avail_shadow++;
*vq->avail_idx = vq->avail_shadow;

/* vq_kick() */
vio_mb();                                          /* avail idx visible before the doorbell */
…  *vq->notify = vq->index;

/* vq_poll_used() */
if (*vq->used_idx == vq->last_used) { … }          /* not done yet */
vio_rmb();                                         /* used idx before used ring / data */
```

The device is not trusted either. `used_ok()` in `driver/vcrypto_hw.c` checks every used
element before the result is used: it must name descriptor 0 (the head of the only chain in
flight) and may not claim more bytes than the chain's device-writable buffers hold. Anything
else marks the device broken, and the driver exits so that a fresh instance resets it.

The barriers are what make this work on Arm. `driver/virtio.h` defines them as compiler
barriers plus `mfence` on x86, and as `dmb oshst` / `dmb oshld` / `dsb sy` on AArch64. The
other observer is a bus master, so the barriers must reach the outer-shareable domain.

> aside positive
>
> Every request in this driver is a chain of a few descriptors: a request header, the IV and
> input data (device reads), and the output and a status byte (device writes). The data goes
> through one DMA bounce buffer, which the driver wipes after every request because it held
> keys and plaintext.

---

## Handle interrupts in a thread
Duration: 8:00

**Goal:** sleep until the device is done, instead of polling.

QNX lets an ordinary thread wait for an interrupt, so no driver code runs in kernel ISR
context. The QNX 8.0 programmer's guide prefers an *interrupt service thread*: the thread
attaches itself with `InterruptAttachThread()` and then blocks only in `InterruptWait()`:

```c
/* driver/vcrypto_hw.c, irq_thread(): runs at SCHED_FIFO priority 63 (-P) */
int id = InterruptAttachThread(dev->vp.irq, 0);   /* this thread becomes the IST */
if (id == -1) { … InterruptAttachEvent() as a fallback … }
…
for (;;) {
    if (InterruptWait(0, NULL) == -1) { … }     /* the kernel has masked the interrupt */
    pthread_mutex_lock(&dev->lock);
    …
    uint32_t isr = virtio_isr_ack(&dev->vp);    /* reading the ISR status clears the line */
    InterruptUnmask(dev->vp.irq, dev->irq_id);
    isr |= virtio_isr_ack(&dev->vp);            /* once more: see the box below */
    if (isr & 1u) {
        dev->irq_count++;
        pthread_cond_broadcast(&dev->cond);     /* wake the requester */
    }
    …
```

The requester (`submit_and_wait()`) kicks the queue and sleeps on the condition variable. Its
timeout is only a 100 ms watchdog against a lost interrupt. The driver counts how each
completion was found, so you can check that interrupts really do the work. After the tests
of the previous step:

```
# cat /dev/vcrypto | grep -e interrupts -e completions
interrupts     : 714
completions    : 15 at once, 703 woken by interrupt, 0 by the lost-interrupt watchdog, 0 by spin (-s)
```

"At once" means QEMU had already completed the request while the driver rang the doorbell.

> aside negative
>
> **A bug this driver really had.** The first version read the ISR status once, before
> `InterruptUnmask()`. Under load, a request sometimes completed in the short gap between the
> read and the unmask. The device raised the line while it was masked, the edge was lost, and
> the line stayed high, so no interrupt ever arrived again: every later completion was found
> by the 100 ms watchdog. The status page made this visible, because it counts completions
> by the way they were found. Reading the ISR status once more after the unmask fixed it.

Three rules for this thread:
* **Attach the interrupt before dropping privileges.** `InterruptAttachThread()` needs the
  `interrupt` ability, and the attach must come from the thread that waits. The driver waits
  until the thread reports the attach before it calls `procmgr_ability()`.
* **Never spin on an `InterruptWait()` error at FIFO priority.** The driver stops the thread
  and falls back to polling every millisecond.
* **Choose its priority on purpose (`-P`).** The default is 63, the highest priority an
  unprivileged process can use, so no application thread can delay the wake-up. The thread does
  very little per interrupt, which is what makes such a high priority acceptable.

> aside positive
>
> The QNX 8.0 programmer's guide calls an interrupt service thread (`InterruptAttachThread()`)
> the preferred method, and attaching an event (`InterruptAttachEvent()`) the alternative; see
> [Handling the interrupt: thread or event?](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/inthandler_Thread_or_Event.html).
> The driver uses the thread and keeps the event only as a fallback.
> `cat /dev/vcrypto` says which one is active on its `irq` line, for example `irq 10 (interrupt service thread)`.

---

## Publish /dev/vcrypto as a resource manager
Duration: 10:00

**Goal:** clients use `open()`, `read()` and `devctl()` on a path, and the driver knows which
client is which.

```c
/* driver/main.c, main() (shortened) */
dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
rattr.nparts_max = 4;
rattr.msg_max_size = sizeof(io_devctl_t) + sizeof(vcrypto_cipher_hdr_t) + VCRYPTO_MAX_IV + VCRYPTO_MAX_DATA + 64;
iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
ifuncs.read = io_read;
ifuncs.write = io_write;
ifuncs.devctl = io_devctl;
cfuncs.open = io_open;
iofunc_attr_init(&attr, S_IFCHR | mode, NULL, NULL);
attr.mount = &mountpoint;                 /* brings in our own OCB allocator */
resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &cfuncs, &ifuncs, &attr);
…
for (;;) { if (dispatch_block(ctp) == NULL) continue; dispatch_handler(ctp); }
```

`read()` serves the status page you saw. Cipher work goes through `devctl()`.

### Per-client state in a custom OCB

The OCB (open control block) is the driver's state for one open descriptor. When a client
process dies, QNX closes its descriptors, so `ocb_free()` is the one place where a crashed
client's device sessions are cleaned up:

```c
static iofunc_funcs_t ocb_funcs = { .nfuncs = _IOFUNC_NFUNCS, .ocb_calloc = ocb_calloc, .ocb_free = ocb_free };
static iofunc_mount_t mountpoint = { .funcs = &ocb_funcs };

static void ocb_free(IOFUNC_OCB_T *o)
{
    vc_ocb_t *ocb = (vc_ocb_t *)o;
    for (unsigned i = 0; i < ocb->nsess; i++) {
        vcrypto_hw_destroy_session(&g_dev, ocb->sid[i]);
    }
    …
```

### Validate every message before touching it

Clients are untrusted. `devctl_checked()` has two QNX-specific checks:

```c
/* Our requests are never part of a combine message: the devctl must start
   at the beginning of the receive buffer, so the bounds below and the
   in-place reply both stay inside it. */
if (ctp->offset != 0) return EINVAL;
…
/* data sent to us must have arrived completely in the receive buffer (msg_max_size) */
if ((get_device_direction(msg->i.dcmd) & DEVDIR_TO) &&
    sizeof(msg->i) + inlen > (size_t)ctp->info.msglen) {
    return EMSGSIZE;
}
```

The first check fixed a real bug in this driver: a client can combine `lseek` and `devctl`
into one message, and then the devctl payload is not where the handler expects it. The
regression test sends exactly that:

```
# ./vccombo 16
combo: 16 lseek parts (256 bytes) + devctl, total msg 328 bytes, len 16 -> MsgSendv=-1 errno=22(Invalid argument) ret_val=0 status=-77 nbytes=0
  after: INFO rc=0
[PASS] combine message with 16 parts rejected, driver alive
```

### Scatter/gather and priority inheritance

The client sends header, IV and data as one `devctlv()` straight from its own buffers. The
driver works on the data in its receive buffer and answers with `MsgReplyv()` and three IOVs.
Neither side marshals the data into an extra buffer.

The dispatch thread receives each message **at the sender's priority**: QNX message passing
gives the driver priority inheritance for free. The driver records the priority each
client's request ran at, and `vcadv prio` checks it with a client at 30 and one at 7:

```
# ./vcadv prio
[PASS] P1 client at priority 30: measured driver thread priority 30: requests ok=y, sent at 30, driver thread ran at 30
[PASS] P2 client at priority 7: measured driver thread priority 7: requests ok=y, sent at 7, driver thread ran at 7
summary: 2 pass, 0 fail
```

---

## Drop privileges
Duration: 5:00

**Goal:** after start-up, the driver can do no more than it needs.

```c
/* driver/main.c, drop_privileges(): keep interrupt, deny and lock the rest */
const unsigned keep = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK;
const unsigned deny = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK;
int rc = procmgr_ability(0,
                         keep | PROCMGR_AID_INTERRUPT,
                         PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETUID,
                         PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETGID,
                         deny | PROCMGR_AID_EOL);
…
if (set_ids && (setgroups(0, NULL) == -1 || setgid(gid) == -1 || setuid(uid) == -1)) return errno;
return procmgr_ability(0, deny | PROCMGR_AID_SETUID, deny | PROCMGR_AID_SETGID, PROCMGR_AID_EOL);
```

The order matters:
1. Map the device memory, allocate DMA memory and attach the interrupt **before** this call.
2. Then drop to uid 100.
3. Then lock `setuid` away, so the driver can never become root again.

Port I/O is denied too, but one x86 detail needs care. libpci reads PCI configuration space
through I/O ports, so `main()` asks for an I/O privilege level at start-up, and threads created
afterwards inherit it. Before the driver is ready, the thread that will parse client messages
and the interrupt thread give it up again; only the signal thread keeps it, because the orderly
shutdown turns off bus mastering through libpci, and that thread never handles a client message:

```c
/* driver/main.c, main(), just before drop_privileges() */
/* this thread parses untrusted client messages from now on: no port I/O */
if (ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)(uintptr_t)_NTO_IO_LEVEL_NONE) == -1) { … }
```

**Checkpoint:** the node belongs to uid 100, and so does the driver:

```
# ls -l /dev/vcrypto; pidin -p devc-vcrypto -f anU
crw-rw----  1 100 100 0,   1 2026-12-11 16:05 /dev/vcrypto
     pid name                                                                                    uid 
 1126421 ./devc-vcrypto                                                                          100 
```

---

## Use the driver from an unchanged application
Duration: 5:00

Applications on QNX 8.0 use the qcrypto library. The repository's plugin,
`qcrypto-vcrypto.so`, registers the device's algorithms with qcrypto, so an application does
not need to know the driver exists. A configuration file decides which requests go where:

```
# cat /tmp/vc/qcrypto.conf
# qcrypto configuration for the demo (QCRYPTO_CONF=/tmp/vc/qcrypto.conf).
# Requests tagged "hw" go to the virtio-crypto device; everything else to OpenSSL.
vcrypto    tags=hw
openssl-3  tags=*
```

`vcdemo check` encrypts and decrypts through qcrypto, once with the tag `hw` (the device) and
once with `sw` (OpenSSL), and compares the results:

```
# export LD_LIBRARY_PATH=/tmp/vc QCRYPTO_CONF=/tmp/vc/qcrypto.conf
# ./vcdemo check
tag "hw" -> plugin vcrypto, tag "sw" -> plugin openssl-3
[PASS] aes-128-cbc padding=none    hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-128-cbc padding=pkcs7   hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-128-cbc padding=iso7816 hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-128-cbc in place, chunk=1190   hw(encrypt) == sw(encrypt), hw(decrypt) == plaintext
[PASS] aes-192-cbc padding=none    hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-192-cbc padding=pkcs7   hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-192-cbc padding=iso7816 hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-192-cbc in place, chunk=21895  hw(encrypt) == sw(encrypt), hw(decrypt) == plaintext
[PASS] aes-256-cbc padding=none    hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-256-cbc padding=pkcs7   hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-256-cbc padding=iso7816 hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext
[PASS] aes-256-cbc in place, chunk=153    hw(encrypt) == sw(encrypt), hw(decrypt) == plaintext
```

**Checkpoint:** the first line says `tag "hw" -> plugin vcrypto`. If it says
`plugin openssl-3`, the plugin was not found; see Troubleshooting.

---

## Crash the driver on purpose
Duration: 8:00

**Goal:** a driver crash costs a restart, not a reboot, and the application does not notice.

On QNX a driver is an ordinary process, so you can plan for its death:

1. **Restart it.** Production systems use QNX's System Launch and Monitor (SLM); the
   repository has a configuration in `config/slm-vcrypto.xml`. Here you use the small
   `vcrypto-supervise.sh`, which restarts the driver whenever it exits.
2. **Reset the device and reclaim state** a killed instance left behind. After `SIGKILL` no
   clean-up code runs, so the new instance destroys stale device sessions at start-up
   (`vcrypto_hw_reclaim()`). That is the work you saw counted on the first status page.
3. **Let clients reconnect.** The qcrypto plugin reopens `/dev/vcrypto`, re-creates its
   session and retries the request once (`reconnect()` in `plugin/qcrypto_vcrypto.c`).
   Retrying is safe only because a failed request changes neither the IV nor the output
   buffer.

Stop the driver you started by hand, start the supervisor, and run an application that
encrypts and decrypts 200 times while you kill the driver twice, first with a segmentation
fault and then with `SIGKILL`:

```
# slay devc-vcrypto
# ./vcrypto-supervise.sh -U 100:100 -G 101 > sup.log 2>&1 &
# sleep 2; ./vcdemo loop 200 > demo.log 2>&1 & sleep 1; slay -s SEGV devc-vcrypto; sleep 1; slay -s KILL devc-vcrypto; wait $!; tail -3 demo.log
round trip  150: ok (0 failed so far)
round trip  200: ok (0 failed so far)
200 round trips, 0 failed
# cat sup.log
Memory fault (core dumped) 
vcrypto-supervise: devc-vcrypto exited (status 139), restart #1
Killed 
vcrypto-supervise: devc-vcrypto exited (status 137), restart #2
# slog2info | grep -e reclaimed -e 'ready:' | tail -3
Dec 11 16:06:00.382           devc_vcrypto.1667074              vcrypto      0  ready: /dev/vcrypto (mode 660, uid 100, gid 100)
Dec 11 16:06:02.378           devc_vcrypto.1720322              vcrypto      0  reclaimed 1 stale device session(s) of a previous instance
Dec 11 16:06:02.381           devc_vcrypto.1720322              vcrypto      0  ready: /dev/vcrypto (mode 660, uid 100, gid 100)
```

**Checkpoint:** `200 round trips, 0 failed`, two restarts in `sup.log`, and a reclaimed
session after the `SIGKILL`.

---

## Attack it with hostile clients
Duration: 5:00

A driver is a trust boundary: any process that can open `/dev/vcrypto` can send it anything.
The repository has two tools for that.

`vcadv malformed` sends 54 malformed requests (bad lengths, ids, operations) and checks that
each one is refused and that nothing leaks:

```
# ./vcadv malformed | tail -4
[PASS] M17 op=3 rejected: rc=22(Invalid argument)
[PASS] M17 op=4294967295 rejected: rc=22(Invalid argument)
[PASS] M99 sessions_open back to baseline: before=0 after=0
summary: 54 pass, 0 fail
```

`vcfuzz` sends random messages from several processes and, now and then, a correct request
whose result it compares with OpenSSL. Here: 2 processes with 20,000 messages each.

```
# ./vcfuzz 20000 1 2
fuzzing pid 1720322: 2 processes x 20000 messages, seed 1
  proc 1: 20000 messages (2187 accepted, the rest refused), 313 oracle checks, 0 wrong
  proc 0: 20000 messages (2169 accepted, the rest refused), 313 oracle checks, 0 wrong
[PASS] F1 no fuzzer process hung or crashed: 0 of 2
[PASS] F2 every oracle request during fuzzing == OpenSSL: 0 processes saw a wrong result
[PASS] F3 driver never restarted: pid before 1720322, after 1720322
[PASS] F4 device sessions back to baseline: before 0, after 0
[PASS] F5 driver still correct after fuzzing: 0 of 20 requests wrong
summary: 5 pass, 0 fail (40000 messages in total, seed 1)
```

**Checkpoint:** `summary: 5 pass, 0 fail`, and the driver's pid is the same before and after.

---

## Clean up
Duration: 1:00

Stop the supervisor; it stops the driver with it (an orderly shutdown that destroys all
device sessions, resets the device and turns off bus mastering):

```
# kill $(cat /tmp/vc/supervise.pid)
```

Then leave the ssh session and stop QEMU (Linux: `Ctrl-a x` in its console; Windows: in PowerShell,
`Stop-Process -Id <QEMU pid>` with the pid that `start-qemu.ps1` printed).

---

## Troubleshooting
Duration: 3:00

Real messages from the test run, and what they mean:

| What you see | Cause | Fix |
|---|---|---|
| `ssh: connect to host 127.0.0.1 port 2222: Connection refused` | QEMU is not running, or QNX has not finished booting | start it with `scripts/start-qemu.ps1` / `start-qemu.sh` and wait for the boot |
| `sh: cd: /tmp/vc - No such file or directory` | the target was rebooted; `/tmp` is in RAM | `scripts/dev.sh deploy` again |
| `pci_device_attach failed: Device Has Already Been Exclusively Attached [(PCI_ERR_ATTACH_EXCLUSIVE)]` | another driver instance owns the device, for example one started by the supervisor | stop the supervisor and the driver (`kill $(cat /tmp/vc/supervise.pid)`, `slay devc-vcrypto`), then start one |
| `cannot initialise virtio-crypto device #0: No such device` (or `#1` with `-i 1`) | no virtio-crypto device with that index; QEMU was started without `-device virtio-crypto-pci` | check `pci-tool -v` for `1af4/1054`; start QEMU with the two extra arguments |
| `/dev/vcrypto: No such file or directory` | the driver is not running | start it (`./devc-vcrypto -U 100:100 -G 101`) |
| `tag "hw" -> plugin openssl-3` | qcrypto did not find the plugin, so `hw` fell through to OpenSSL | `export LD_LIBRARY_PATH=/tmp/vc` |
| `qcrypto init (): config file loading failed` | `QCRYPTO_CONF` points nowhere | `export QCRYPTO_CONF=/tmp/vc/qcrypto.conf` |
| `[SKIP] … algorithm not offered by this device` | QEMU's builtin crypto backend offers AES-CBC only | expected; not an error |

Problems you may hit when you write your own driver:

| Symptom | Cause | Fix |
|---|---|---|
| `mmap(MAP_PHYS)` or `InterruptAttachThread()` fails with `EPERM` | privileges were dropped too early | do both before `procmgr_ability()` |
| The device never completes; the requester times out | missing barrier before the doorbell, or bus mastering off | `vio_mb()` before the kick; check `PCI_CMD_BUSMASTER` |
| Works on x86, corrupt data on Arm | cached DMA memory or missing outer-shareable barriers | `PROT_NOCACHE` on non-x86, `dmb oshst`/`dmb oshld` |
| Interrupts stop under load; only the watchdog finds completions | a completion between the ISR read and the unmask left the line high | read the ISR status again after `InterruptUnmask()` |
| `devctl` payload is garbage for some clients | combine messages | reject `ctp->offset != 0` |

---

## Next steps
Duration: 1:00

* Read the whole driver with the code tour in the
  [README](https://github.com/flip18731/qnx-virtio-crypto#code-tour), and its failure-mode
  table in [docs/SAFETY.md](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/SAFETY.md).
* Run it on AArch64: the same source drives the device over virtio-mmio on QEMU's `virt`
  machine (`make ARCH=aarch64le`, `devc-vcrypto -M qemu-virt`). Only the transport changes;
  see [docs/AARCH64.md](https://github.com/flip18731/qnx-virtio-crypto/blob/main/docs/AARCH64.md).
* Start the driver with SLM instead of the supervisor script:
  [config/slm-vcrypto.xml](https://github.com/flip18731/qnx-virtio-crypto/blob/main/config/slm-vcrypto.xml).
* Point `vcadv` and `vcfuzz` at your own driver: the checks are generic for a devctl-based
  resource manager with sessions.
* Reference: [QNX OS 8.0 programmer's guide on interrupts](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/inthandler.html),
  [resource managers](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.resmgr/topic/about.html),
  [`procmgr_ability()`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/procmgr_ability.html).
