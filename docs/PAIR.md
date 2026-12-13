# One installer, two virtual crypto devices

The installer stays alive while its crypto driver is stopped twice. The QNX resource manager returns at the same path, `/dev/vcrypto`, on a different virtual device. A qcrypto context in the installer holds the CBC chaining state. The default vcrypto plugin can reopen the connection, create a session with its cached key and retry. The supervisor selects the next device index when its child exits.

## Check the recording in under a minute

From the repository root, use Node.js 20 or newer. No packages, VM or QNX SDK are needed to check the saved text.

```sh
node tests/check-pair.cjs
```

Open [the Arm log](../evidence/pair-run.log#L67-L114). The original file digest is on [line 8](../evidence/pair-run.log#L8). The installer output is collected in a separate file and printed after the snapshots. Its progress lines are buffered in this transcript. The [serial recording](../evidence/pair-run.cast) preserves when each console chunk arrived on the host.

| Driver instance | MMIO address | IRQ | Successful requests | Ciphertext bytes |
|---|---|---:|---:|---:|
| A | `0xa003c00` | 78 | 65 | 2,162,672 |
| B | `0xa003e00` | 79 | 64 | 2,097,152 |
| A again | `0xa003c00` | 78 | 64 | 2,031,648 |

Only one installer was using device AES in this section. The three counts sum to **6,291,472 bytes**. Subtract the 32-byte header and the 32-byte HMAC from the 6,291,536-byte package and the result is identical. A 6 MiB plaintext needs one full 16-byte PKCS#7 padding block. The counter boundaries can differ from the displayed progress milestones because qcrypto buffers data.

The source and installed file have the same SHA-256 digest. The checker also rejects 22 deliberately inconsistent copies of the log. This tests consistency. A new guest run is needed to exercise the device again.

## What changes the outcome

- **Cold start.** Without the driver, the sample wildcard in `qcrypto.conf` allowed OpenSSL to handle a request tagged `hw`. With `VCRYPTO_REQUIRE_DEVICE=1`, the sample clients check the selected AES context before using it. They refuse a different provider. The test also forces software selection while the driver is available. The [helper](../tools/vcprovider.h) assumes a trusted configuration. The provider name is not hardware attestation. HMAC, SHA-256 and key object handling can still use software.
- **No restart.** First install a 1 MiB image. Interrupt its replacement at the 2 MiB progress milestone. The installation returns an I/O error, removes the partial output and preserves the previous file's digest.
- **Two restarts.** Retry the same sealed update at the same destination. The [supervisor](../scripts/vcrypto-supervise.sh) runs with `--pair`. On each child exit it alternates indices 0 and 1, starting at 0. The guest test stops the driver at the 2 and 4 MiB milestones. The installer finishes on A. The default single-device mode remains available.
- **Two clients.** In a separate pass, two sessions are open before switching from A to B. The installer and the round-trip client both report the vcrypto provider. The output digest matches, and 250 round trips finish with zero failures. QNX priority inheritance checks observe priorities 30 and 7 before and after the switch. The test reattaches A once for startup reclamation, then shuts it down.

## Run it from source

Build a new diskless image following [the Arm instructions](AARCH64.md). The image needs the current binaries and test script. Use the standard cached-key plugin. On a host with Node.js 20 or newer and QEMU installed, run the following from the repository root, choosing unused filenames.

```sh
node scripts/demo-pair.cjs /path/to/your/output/ifs.bin new-run.log new-run.cast
node tests/check-pair.cjs new-run.log
```

Set `QEMU_ARM` to the emulator path if needed. The runner launches a new Arm guest, with two built-in virtio-crypto backends, 512 MiB of memory, no NIC, no external disk and a loopback serial connection. It stops its own guest on exit. The test uses fresh files in the RAM disk. The script has a 240-second host timeout. The [guest script](../tests/pair-guest.sh) runs only in the isolated test environment.

The recorded run used an existing QNX 8.0 Arm IFS build recipe with the three rebuilt clients, the updated supervisor and the guest script inserted using `mkifs`. No SDK or boot image is distributed.

## Limits

Both devices share one QEMU process. The test stops a driver process during simulated flash-write delays. It does not establish a physical device failure, loss of power, independent hardware fault domains, or interruption of an individual DMA request. Pair mode assumes equivalent devices and a trusted run directory. It does not probe their health. Reconnection depends on a local key copy. The no-key-cache build requires application reinitialization. A fresh driver's session count describes that instance only and cannot prove erasure of secrets inside a previously used device. QNX SLM is exercised separately in [scene 8](../evidence/demo-run.log#L161-L174).
