# A completed request with no reply

What happens if AES finishes, but the client never receives the result? In the [control run](../evidence/admission-healthy.log), a QNX application received an I/O error on block two. With the supervisor running, the same test completed all three blocks, even when the replacement failed its startup check.

## Check the records locally

From the repository root with Node.js 20 or later, run

```sh
node tests/check-admission.cjs
node tests/check-pair.cjs --checked
```

The first command checks the event sequence, client and driver PIDs, selected devices, block results and counters. It also checks that 184 altered versions of the four logs fail validation. The second requires all five supervised status snapshots to include passing startup checks. These are consistency checks on saved output. A fresh guest run is needed to reproduce the experiment.

| Arm QNX 8.0 guest | What changed | Observed outcome |
|---|---|---|
| [Healthy pair](../evidence/admission-healthy.log) | Two virtual devices. The first driver exited before replying. | Without supervision the client stopped at block two. With supervision B handled blocks two and three. A later restart selected A. |
| [Wrong answer](../evidence/admission-wrong.log) | A lab wrapper flipped one bit of B's sixth startup result after a successful device completion. | AES-256-CBC decryption failed the comparison. B refused registration. A resumed the stream and remained selected on the next restart. |
| [Missing B](../evidence/admission-missing.log) | QEMU exposed only one crypto device. | Index 1 returned `ENODEV`. A resumed the stream. The next restart skipped index 1. |
| [Neither device present](../evidence/admission-none.log) | QEMU exposed no crypto devices. | Both indices were refused. The supervisor exited with status 78 and the device path was absent. |
| [Regular driver](../evidence/checked-pair.log) | The [two-device test](PAIR.md) ran with startup checks enabled, without the fault executable. | The 6 MiB installation survived A → B → A with matching SHA-256. A separate concurrent installation and 250 round trips completed without errors. |

The guest appends the supervisor's trace **after** the client output. Read each section in order. The trace is buffered separately, so line positions across sections do not give timing measurements.

## How the lost reply works

The [test-only linker wrapper](../tests/admission-fault.c) exits immediately before the second successful 16-byte cipher reply would call QNX `MsgReplyv`. The [client](../tests/admission-stream.c) uses one qcrypto context, makes one encryption call for each block and compares each answer to a fixed reference. It contains no retry loop. The default plugin recreates the session and retries the unacknowledged block once using the last confirmed CBC state.

The first driver completed two blocks and replied to one. The next admitted driver processed two blocks. That is **64 bytes of device work for 48 verified bytes** in the first supervised stream, excluding startup checks. Block two was computed twice. This result makes no exactly-once execution guarantee. The later three-block run uses a fresh client to check the next restart.

## Use the startup check on QNX

Use `-K` for one driver or run the following in a trusted deployment directory containing both the supervisor and driver on QEMU Arm. Ensure no existing instance owns the path.

```sh
./vcrypto-supervise.sh --checked-pair -U 100:100 -G 101 -M qemu-virt
```

The [supervisor](../scripts/vcrypto-supervise.sh) chooses the index and passes `-K` on every start. The original single-device and `--pair` modes retain their defaults.

1. After reclaiming stale sessions and before registering the device path, the [driver](../driver/startup_test.c) creates, uses and closes sessions on the actual virtio queues. It checks two blocks in each direction for AES-128, AES-192 and AES-256 against [NIST SP 800-38A, Appendix F.2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf). Decryption starts from the published ciphertext.
2. On success, `cat /dev/vcrypto` includes `startup AES-CBC: PASS (6 requests, 192 bytes)`. Startup transfers are accounted for separately from client requests and bytes. Interrupt counters still include startup activity. The public devctl ABI is unchanged.
3. An open failure with `ENODEV` or a failed startup test returns 78. The checked supervisor skips that index until the operator restarts the supervisor. It tries the other candidate immediately or exits 78 if both are excluded. Other exits use the existing restart backoff.

The check covers startup only. It cannot detect all later faults, certify hardware or guarantee that recovery fits the plugin's reconnect window. The two virtual devices share one host. Transparent retry depends on the default plugin retaining a key copy. The `PLUGIN_NO_KEY_CACHE=1` build gives up that capability. Set `VCRYPTO_REQUIRE_DEVICE=1` for the supplied clients that enforce provider selection. Supervisor policy alone cannot prevent an application using another provider.

## Reproduce in disposable guests

Use the [Arm prerequisites and image instructions](AARCH64.md), an SDP with the QEMU virt startup package, Node.js 20+ and QEMU with virtio-crypto support. Set `QEMU_ARM` if needed. Use two new directories and fresh output names. The image commands below use the example public key path from the Arm instructions.

```bash
set -e
work=$(mktemp -d)
scripts/mkimage-aarch64.sh "$work/regular" --ssh-ident="$HOME/.ssh/id_ed25519.pub"
VCRYPTO_ADMISSION_LAB=1 scripts/mkimage-aarch64.sh "$work/lab" --ssh-ident="$HOME/.ssh/id_ed25519.pub"
for scenario in healthy wrong missing none; do
    node scripts/demo-pair.cjs --admission "$scenario" "$work/lab/output/ifs.bin" "$work/admission-$scenario.log"
done
node tests/check-admission.cjs "$work"
node scripts/demo-pair.cjs --checked "$work/regular/output/ifs.bin" "$work/checked-pair.log"
node tests/check-pair.cjs --checked "$work/checked-pair.log"
```

The [runner](../scripts/demo-pair.cjs) starts a separate RAM guest for each case with loopback serial, no NIC and no external disk. The recorded runs used the local QNX 8.0 Arm IFS recipe rebuilt with `mkifs`. The image-generation commands above are the repository build path. Neither an SDK nor an image is distributed.

For a compile-only check, use `make ARCH=aarch64le admission-tests` or `make ARCH=x86_64 admission-tests` in the SDP environment. Lab executables, including the [VCOTA2 staging test](RESILIENCE.md), are built under `build/admission/<arch>/`, outside the normal deployment directory. The regular driver and installer link no fault wrappers. Keep the lab image and its launcher out of deployments.
