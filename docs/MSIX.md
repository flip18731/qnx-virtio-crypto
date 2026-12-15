# MSI-X, with the interrupt line as the fallback

`devc-vcrypto` uses MSI-X when the device and libpci offer it, and the shared PCI interrupt
line (INTx) when they do not. Nothing has to be configured. The status page and `vctop` say
which one is in use:

```
pci            : B0:D5:F0 (1af4:1054) irq 260 (MSI-X, 2 vectors, interrupt service thread)
pci            : B0:D5:F0 (1af4:1054) irq 10 (interrupt service thread)
```

Result of the test matrix on QNX OS 8.0 x86_64 in QEMU: **36 checks, 0 failed**
([`evidence/msix-run.log`](../evidence/msix-run.log); `node tests/check-msix.cjs` checks the
log without a QNX system). Four of the nine cases use injected faults; see
[What is real and what is injected](#what-is-real-and-what-is-injected). Two more boots give the
driver other devices, one with a single vector and one without the capability:
**23 checks, 0 failed** ([`evidence/msix-variants.log`](../evidence/msix-variants.log)).

## Two vectors, two threads

| MSI-X table entry | Raised by the device for | Handled by | Priority |
|---|---|---|---|
| 0 | a configuration change (the device's status word) | `vcrypto-cfg`, an interrupt service thread | 10 |
| 1 | a completion on the data queue or the control queue | `vcrypto-irq`, an interrupt service thread | 63 (`-P`) |

Why two, and why not one vector per queue:

- **A completion never waits behind anything else.** The completion thread does one thing:
  unmask and wake the request that is waiting. With MSI-X it no longer reads the device's ISR
  status register, because the vector already says what happened. On the interrupt line it
  has to read that register on every interrupt, to acknowledge the line and to tell a
  completion from a configuration change.
- **A configuration change cannot disturb real-time work.** It is handled by its own thread
  at priority 10, which reads the status word and logs a line only if the device changed
  between ready and not ready. A device that fired this interrupt in a storm would occupy a
  priority-10 thread, not the priority-63 one.
- **One vector for both queues is enough**, because the interrupt only wakes: whoever waits
  looks at its own queue. With one request in the device there is never a completion on both
  queues at once; with `-q` ([INFLIGHT.md](INFLIGHT.md)) a control request can finish while
  data requests are in flight, and the one interrupt wakes both the control request's waiter
  and, with a pulse, the dispatch thread that collects the data queue.

If the device has only one vector to give, it goes to the queues and configuration changes
are not signalled (they are not on a device without the vector either); see
[Two other devices](#two-other-devices). Table entries beyond the ones used are marked unused
before the capability is enabled.

## How it is done on QNX

MSI-X is not a kernel call on QNX. libpci loads a *capability module* for it
(`pci_cap-0x11.so`) and pci-server allocates the interrupt numbers:

| Step | Call | Where |
|---|---|---|
| Find the capability | `pci_device_find_capid(bdf, CAPID_MSIX)`, `pci_device_read_cap()` | `msix_open()` in [`driver/virtio_pci.c`](../driver/virtio_pci.c) |
| How many entries does the device have? | `cap_msix_get_nirq()` | `virtio_pci_msix_on()` |
| Mark the entries that will not be used | `cap_msix_set_irq_entry(hdl, cap, entry, -1)` | |
| Enable, all or nothing | `pci_device_cfg_cap_enable(hdl, pci_reqType_e_MANDATORY, cap)` | |
| Read the interrupt numbers, in table order | `pci_device_read_irq()` | |
| Tell the device which entry is for what | write `msix_config` and `queue_msix_vector`, **read them back** | `virtio_pci_init()`, `virtio_pci_setup_queue()` |
| One thread per interrupt | `InterruptAttachThread()` + `InterruptWait()` | `start_ist()` in [`driver/vcrypto_hw.c`](../driver/vcrypto_hw.c) |
| Let the first interrupt through | `cap_msix_unmask_irq_entry()` | `virtio_pci_msix_unmask()` |
| Shutdown | `pci_device_cfg_cap_disable()`, then the device reset and bus mastering off | `virtio_pci_release()` |

Two details that cost time and are not obvious from the headers:

- **The capability module is found through `PCI_CAP_MODULE_DIR`.** A driver started from an
  ssh shell or from a script may not have it in its environment (on the stock QEMU image the
  modules are in `/proc/boot`). If the variable is unset, the driver looks in the usual
  places for `pci_cap-0x11.so` and sets it. If no module can be loaded, the driver logs that
  and uses the interrupt line.
- **A device may refuse a vector.** virtio lets a device answer `0xffff` (`VIRTIO_MSI_NO_VECTOR`)
  when it cannot bind a vector to a queue. A driver that does not read the value back would
  wait for interrupts that never come. This driver reads it back; on a refusal it turns MSI-X
  off, resets the device and runs the whole initialisation again on the interrupt line.

## When the interrupt line is used

| Situation | Log line | Tested |
|---|---|---|
| `-I intx` on the command line | `MSI-X not tried (-I intx): INTx line, IRQ 10` | case 2 |
| The device has no MSI-X capability (virtio-mmio on AArch64 has none) | none: nothing to report | AArch64 runs; a PCI device without it: [Two other devices](#two-other-devices) |
| The capability module cannot be loaded | `MSI-X capability module not loaded (...): the INTx line is used` | case 4 (real: the module directory is empty) |
| pci-server cannot enable it | `MSI-X not enabled (...): the INTx line is used` | case 5 (injected) |
| The device refuses the queue vector | `the device did not take MSI-X vector 8 for queue 0` | case 6 (injected) |
| The device refuses the configuration vector | `the device did not take MSI-X vector 8 for configuration changes` | case 7 (injected) |

In every one of these cases the driver then behaves exactly as it did before MSI-X support
existed: the same thread, the same double read of the ISR register around `InterruptUnmask`.

## The test matrix

[`tests/msix-guest.sh`](../tests/msix-guest.sh) runs on the target. Every case starts a
driver, runs the same workload through it (the NIST SP 800-38A known answers and a cross-check
of random requests against OpenSSL), and then reads the driver's own counters of how each
completion was found.

| Case | What is done | What the log shows |
|---|---|---|
| 1 | Normal start | Two vectors (IRQ 260 queues, IRQ 259 configuration). 981 requests woken by interrupt, 7 complete at once, 0 found by the watchdog, 0 configuration interrupts |
| 2 | `-I intx` | IRQ 10, no MSI-X. 878 woken by interrupt, 110 complete at once, 0 by the watchdog |
| 3 | The driver is killed with `SIGKILL` three times, then started | The same two interrupt numbers again. The successor did not find MSI-X still enabled: pci-server had cleaned up after the dead process |
| 4 | libpci cannot load `pci_cap-0x11.so` (not injected: `PCI_CAP_MODULE_DIR` points to an empty directory) | The driver logs it, uses IRQ 10, all results correct, 0 by the watchdog |
| 5 | pci-server "has no vectors" | Fallback to IRQ 10, all results correct, 0 by the watchdog |
| 6 | The device refuses the queue vector | Read back, fallback to IRQ 10, all results correct |
| 7 | The device refuses the configuration vector | Read back, fallback to IRQ 10, all results correct |
| 8 | Completions arrive on the *configuration* vector | All results still correct: 0 woken by interrupt, 355 found by the 100 ms lost-interrupt watchdog. The configuration thread ran 358 times and changed nothing; 0 errors |
| 9 | Normal start after all of the above | The same two vectors as in case 1 |

Case 8 is the one that matters for safety: an interrupt that goes to the wrong place makes
the driver slow, not wrong, and the counters show it (`watchdog` is no longer 0, in red in
`vctop`).

Run it yourself:

```bash
make ARCH=x86_64 msix-tests && scripts/dev.sh deploy
. scripts/env.sh
qscp build/msix/x86_64/vc-msix-fault tests/msix-guest.sh root@$QNX_SSH_HOST:$TARGET_DIR/
scripts/dev.sh run "chmod +x vc-msix-fault; sh ./msix-guest.sh"
```

### Two other devices

QEMU's device has two vectors unless it is told otherwise. Two more boots of the same image
give the driver other devices, with one more property on the `-device virtio-crypto-pci,...`
option:

| Device | Run on the target | What the log shows |
|---|---|---|
| `vectors=1`: one MSI-X vector | `sh ./msix-guest.sh one-vector` | pci-tool lists the capability. The one vector (IRQ 259) carries the virtqueues and there is no configuration thread. Of 988 device requests, 921 were woken by interrupt and 67 complete at once, 0 found by the watchdog. The same vector again after three `SIGKILL`s. `-I intx` works on this device too. 14 checks |
| `vectors=0`: no MSI-X capability | `sh ./msix-guest.sh no-msix` | pci-tool lists five capabilities, none of them MSI-X. The driver logs nothing about MSI-X and uses IRQ 10. Of 988 device requests, 984 were woken by interrupt, 0 found by the watchdog; the same after three `SIGKILL`s. 9 checks |

The transcript of both runs is [`evidence/msix-variants.log`](../evidence/msix-variants.log);
`node tests/check-msix.cjs` checks it together with the matrix.

The other tests were repeated with MSI-X in use: the 86 adversarial checks, the fuzzer
(240 000 messages, 5 invariants, 0 failed), the priority test and the demo scenes
([`evidence/demo-run-msix.log`](../evidence/demo-run-msix.log), `node tests/check-demo.cjs`).

## What is real and what is injected

Real: QNX OS 8.0 in QEMU, QEMU's virtio-crypto PCI device with its MSI-X table, pci-server's
allocation of the interrupts, the driver's threads, and every result and counter in the log.

Injected, in cases 5 to 8 only: QEMU's device takes every vector it is asked for, pci-server
always has vectors, and the device never raises a configuration change. Three paths of the
driver would never run. [`tests/msix-fault.c`](../tests/msix-fault.c) is linked into a
separate test binary (`vc-msix-fault`, the same pattern as `tests/admission-fault.c`) and
changes what the driver is told in two places: the return value of
`pci_device_cfg_cap_enable()`, and which table entry the driver asks the device for. In cases
6 and 7 the refusal itself then comes from the device, which is asked for an entry its table
does not have. `devc-vcrypto` itself contains neither wrapper.

## Limits

- Tested on QEMU x86_64 only. The AArch64 runs use virtio-mmio, which has one interrupt line
  and no MSI-X.
- A device with one vector and a PCI device without the capability were run with QEMU's own
  device (`vectors=1`, `vectors=0`), not with another device model.
- The configuration-change thread has only ever seen the stray interrupts of case 8. QEMU's
  virtio-crypto device does not change its status word at run time.
- One vector serves both queues: each waiter checks its own queue. A driver with several
  data queues would want one vector per data queue.
- No interrupt latency is measured or claimed.
