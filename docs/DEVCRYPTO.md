# The third door: `/dev/crypto` and stock OpenSSL

QNX OS 8.0 has two crypto APIs. Applications written for QNX use **qcrypto**. Software that
comes from Linux or BSD uses the **cryptodev** interface, `/dev/crypto`, which QNX serves with
the `devcrypto` resource manager and a backend plugin; OpenSSL has an engine for it.

`devc-vcrypto` is reachable through both, and through its own `devctl` API:

```
 qcrypto application      cryptodev application     OpenSSL 3 (-engine devcrypto)      your own code
        │                         │ ioctl(CIOCCRYPT)         │                               │
 qcrypto-vcrypto.so          /dev/crypto  ◄──────────────────┘                               │
        │                    devcrypto + devcrypto-vcrypto.so                                │
        │ devctlv()               │ devctlv()                                                │ devctlv()
        └───────────────┬─────────┴────────────────────────────────────────────────────────┘
                        ▼
                  /dev/vcrypto   devc-vcrypto: the only process that touches the device
```

Result on QNX OS 8.0 x86_64 in QEMU: `vcdevcr all` **16 checks, 0 failed**; a `/dev/crypto`
client keeps getting correct results while the driver is killed; stock `openssl enc` encrypts
3 MiB through the device with output identical to OpenSSL in software
([`evidence/devcrypto-run.log`](../evidence/devcrypto-run.log); scene 11 of `scripts/demo.sh`;
`node tests/check-devcrypto.cjs` checks the log without a QNX system).

## What the plugin does

[`plugin/devcrypto_vcrypto.c`](../plugin/devcrypto_vcrypto.c) is a backend for QNX's
`devcrypto` service:

```sh
devcrypto -o verbose /path/to/devcrypto-vcrypto.so
```

| Property | How |
|---|---|
| **It owns no hardware** | The plugin is a client of `/dev/vcrypto` like any other program. The `devcrypto` process needs no I/O privilege, no PCI access and no DMA memory; the driver stays the only owner of the device, with its one remaining ability |
| **Nothing is lost** | `devcrypto` loads exactly one plugin. This one first loads QNX's own `devcr-openssl.so`, lets it register every software algorithm it has (digests, HMAC, AES-GCM, ...), and then registers the device's algorithms on top. The service keeps one entry per cryptodev id, so the later registration wins |
| **Only what the device has** | The plugin asks the driver for the device's algorithm mask when it is loaded. From QEMU's builtin backend `/dev/crypto` gets AES-CBC and AES-CMAC; with a backend that offers them, AES-ECB and AES-XTS too |
| **AES-CMAC on a cipher-only device** | Built from the device's AES-CBC (NIST SP 800-38B, RFC 4493): the subkeys from one encrypted zero block, then CBC over the message; the CBC value is kept between updates so a message of any length costs one block of state |
| **A driver crash is not visible** | An unknown session id or a dead connection is repaired inside the request: reconnect, create the device session again, repeat. Repeating is safe because a failed request has written no output |
| **More sessions than the device has** | `devcrypto` has no session limit; the device has 256 and the driver gives one process 64. Device sessions are a small shared pool (16 by default), found by algorithm, direction and key (compared in constant time); the least recently used idle one is replaced |
| **It obeys the guard** | If a monitor lowers the quota of the `devcrypto` process, the pool sheds its own idle sessions and shrinks to the quota |
| **Requests larger than 64 KiB** | Split into device requests, with the CBC chaining value carried across |

## Stock OpenSSL

Nothing in OpenSSL is patched or rebuilt. QNX ships a `devcrypto` engine and an ioctl shim:

```sh
export OPENSSL_ENGINES=/path/with/devcrypto.so
LD_PRELOAD=libdevcr-ioctl.so.1 openssl enc -engine devcrypto -aes-256-cbc -K $KEY -iv $IV -in fw.bin -out fw.enc
```

In the recorded run 3 MiB took 769 device requests (the engine works in 4 KiB pieces), and the
output was byte-identical to the same command without `-engine`.

## What is tested

[`tests/devcr.c`](../tests/devcr.c) (`vcdevcr`) uses only the cryptodev ioctls:

| Check | Result |
|---|---|
| AES-128/192/256-CBC known answers (SP 800-38A) | pass |
| AES-CMAC: the four RFC 4493 messages (0, 16, 40, 64 bytes) | pass |
| The device did the AES: the driver's request counter moved by exactly the expected number | pass |
| SHA-256 and HMAC-SHA-256 still work, and stayed in software (the driver's counter did not move) | pass |
| 200 random AES-CBC requests, some above 64 KiB: encrypt == OpenSSL, decrypt == input | pass |
| 200 random AES-CMAC tags (0 B to 80 KiB) == OpenSSL's CMAC | pass |
| 100 `/dev/crypto` sessions with 100 keys open at once, each used three times in turn | pass |
| 4 threads, 50 AES-256-CBC round trips each, one key per thread | pass |
| `vcdevcr loop` while the driver is killed with `SIGKILL` | 150 of 150 round trips correct |
| `openssl enc -engine devcrypto`, 3 MiB | identical to software |

AES-ECB and AES-XTS are reported as skipped: QEMU's builtin backend does not offer them, so
that code has not run against a device.

## Which door for what

| | `/dev/vcrypto` or qcrypto | `/dev/crypto` |
|---|---|---|
| The driver sees | each client process, with its own quota, telemetry and priority record | one client: the `devcrypto` process |
| Priority | the driver serves a request at the client's priority (priority inheritance, measured) | the request passes through `devcrypto` first |
| Use it for | QNX applications; anything that needs per-client isolation | ported software, OpenSSL, anything that already speaks cryptodev |

This is why the driver is a resource manager of its own and not only a `devcrypto` plugin: a
plugin that drove the hardware itself would put the device, the interrupt thread and the I/O
privileges into the `devcrypto` process, and every client would look the same to it.

## Limits

- Tested on QEMU x86_64. The plugin builds for AArch64 and has not been run there.
- The stock image has no `devcrypto` service: `scripts/dev.sh devcrypto` copies it, QNX's
  software plugin, the ioctl shim and the OpenSSL engine from your SDP to the target.
- Keys pass through the `devcrypto` process and, as with every virtio-crypto session, through
  the guest (see the README, Security model).
- Per-client accounting ends at `devcrypto`; see the table above.
