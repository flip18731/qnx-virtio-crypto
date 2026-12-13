# A hundred lost replies and one wrong bit

One installer process updated a 4 MiB image while **100 distinct QNX driver processes** exited after computing a result and before replying. At chunk 105 a lab wrapper changed one bit in device B's successful reply. The installer used an independent calculation to identify the incorrect answer, closed its session on B, obtained a fresh result from A, and verified the entire staged image before replacing the old one.

Is the second device worth its cost? See the [controlled comparison](STRATEGY.md) of one device, a standby device and two devices.

[First guest log](../evidence/resilience.log) · [Second guest log](../evidence/resilience-repeat.log) · [Installer](../tools/vcota2.c) · [Guest test](../tests/resilience-guest.sh)

## Verify the evidence

Run these commands from the repository root with Node.js 20 or later. No SDK or installed npm packages are needed.

```sh
node tests/check-resilience.cjs
node tests/check-resilience.cjs evidence/resilience-repeat.log
node tests/check-resilience.cjs evidence/resilience-recheck.log
```

The [checker](../tests/check-resilience.cjs) requires matching source and output digests, the same installer PID before and after the failures, 100 different terminated driver PIDs, 100 verified recoveries, distinct MMIO addresses and IRQs, and zero open sessions at each final snapshot. It also checks the adverse cases and rejects 347 altered versions of each transcript. This checks internal consistency. Anyone can edit a text file. Reproduce the experiment in a fresh guest to test the code.

| Recorded run | Recovered | Median | P95 | P99 | Max |
|---|---:|---:|---:|---:|---:|
| First | 100/100 | 58.432 ms | 96.381 ms | 117.795 ms | 143.884 ms |
| Second | 100/100 | 59.386 ms | 111.418 ms | 145.295 ms | 150.712 ms |
| [Re-check](../evidence/resilience-recheck.log), installer with the four [strategies](STRATEGY.md), default dual | 100/100 | 97.676 ms | 144.437 ms | 172.070 ms | 184.252 ms |

Each interval starts when the installer sees an error from a cipher request. It ends after reconnecting to the same device address, recreating the session, replaying the chunk and matching its authenticated digest. It includes the request on B if A failed first. It excludes time before the IPC error and the later file commit. The installer records guest monotonic microseconds. The median averages the two central samples. Percentiles use nearest rank. Host load, the 10 ms retry sleep and scheduling affect the results. They describe this test harness in emulation and establish no deadline guarantee.

## How to read the stress case

The client log is printed before the separate driver trace. Their positions in the combined output do not indicate simultaneous wall-clock events.

- A test-only [linker wrapper](../tests/admission-fault.c) exits immediately before the second successful 32 KiB reply of each of the first 100 drivers on A. The guest script observes exit 77 each time and immediately launches another driver on the same MMIO index. Each fresh driver must pass its startup test. The last A is the regular driver. This is a controlled restart loop, separate from the backoff in the normal supervisor.
- For chunks 2 through 101, B receives the request before the installer waits for A to return. The installer holds the chunk until the recovered A reproduces the authenticated result. The application stays alive. A lost reply can cause a second computation.
- At chunk 105 the test wrapper flips one bit **after** B completes a normal request. Its success status is unchanged. The two results disagree. The installer checks a software reference against the authenticated chunk digest, requires exactly one matching device, closes B and asks A to decrypt the original chunk again. Only the independently confirmed fresh answer can reach the staging file.
- The last A processed chunks 101 through 129 plus one extra computation for 105. That accounts for 29 full chunks and 16 padding bytes, or 950,288 bytes in 30 requests. B stops at 105 requests and 3,440,640 bytes. Earlier A instances are absent from this last snapshot. No startup-test traffic is included.
- The driver reports zero open sessions after the client exits. These counters cover the current instances. They cannot establish key erasure in a backend that outlived an earlier process.

## Additional controls in each recording

| Case | Expected outcome |
|---|---|
| Package with an appended byte | Reject before opening either device. |
| No devices, or A without its startup check | Reject before processing payload data. |
| Both devices return the same wrong bit | The authenticated digest catches it even though the two answers agree. |
| A returns a wrong answer and B fails the repair | Reject the fresh answer. |
| [Staging-file fault](../tests/ota-stage-fault.c) after sync | Reject during full-file readback. |
| Input sizes 0, 1, 15, 16, 17, 32767, 32768 and 32769 bytes | Match the original SHA-256, including the padding-only final chunk where applicable. |
| A alone returns a wrong answer | Isolate A, recompute on B and match the original image. |

Each of the six rejected installations checks the old file's digest and absence of leftover staging files. The readback test also shows the cost of checking both devices. A healthy 4 MiB update uses **two sets of 129 hardware-interface requests**, each carrying 4,194,320 bytes including padding. Additional work includes chunk hashes, package authentication and reading the output back.

## Run the optional mode on QNX

Use a trusted guest with two virtual crypto devices and no other driver owning either index. The following example uses the Arm deployment in `/tmp/vc`. Start each supervisor in its own terminal with a separate, private run directory. For an unattended service use a service manager configured for the required restart policy.

```sh
cd /tmp/vc
mkdir -m 700 run-a
VCRYPTO_RUNDIR="$PWD/run-a" ./vcrypto-supervise.sh -K -M qemu-virt -U 100:100 -i 0 -p /dev/vcrypto-a
```

```sh
cd /tmp/vc
mkdir -m 700 run-b
VCRYPTO_RUNDIR="$PWD/run-b" ./vcrypto-supervise.sh -K -M qemu-virt -U 100:100 -i 1 -p /dev/vcrypto-b
```

In a third terminal with access to both nodes, use a private directory with fresh filenames. Supply a source image and a 64-byte key file. For a test key use `vcota keygen` with a new filename. Keep the key file separate from the package.

```sh
export PATH="/tmp/vc:$PATH" LD_LIBRARY_PATH="/tmp/vc:${LD_LIBRARY_PATH:-}" QCRYPTO_CONF=/tmp/vc/qcrypto.conf
vcota seal2 demo.keys source.img update.bin
vcota install2 demo.keys update.bin current.img
vcota sha256 source.img
vcota sha256 current.img
```

The original `seal` and `install` remain available for VCOTA1 and the qcrypto plugin. Use matching command pairs. VCOTA2 uses native `devctlv` requests directly because it needs two concurrent sessions on different nodes. Requests are issued sequentially. The additive `DCMD_VCRYPTO_IDENTITY` query reports the guest bus, address and startup-test status for the open descriptor. Both drivers must report distinct addresses on the same bus. Reconnection must return the original address. This assumes trusted drivers and configuration.

## Package and publication rules

The [VCOTA2 format](../tools/vcota2.c) is bounded to 64 MiB of plaintext. It holds a full package snapshot in memory to avoid reopening a changing input. It uses a 64-byte header containing the eight-byte magic, little-endian image length, 16-byte IV and SHA-256 of the unpadded image. A table follows with one SHA-256 per 32 KiB chunk of padded plaintext, including any short final chunk, then AES-256-CBC ciphertext and HMAC-SHA256 over all preceding bytes. The two halves of the key file serve different purposes. The digest table is visible and can reveal repeated plaintext chunks. Use the format only where this disclosure is acceptable.

The installer authenticates the snapshot before device access. CBC retries take their IV from the package header or previous ciphertext block. The independent OpenSSL calculation resolves disagreements. It never substitutes software plaintext for missing device output. A transport failure allows up to 300 attempts to reopen, with a 10 ms pause per failed attempt, and one replay. A missing, invalid or ambiguous result can abort the installation. These retry counts do not bound slow device calls. Isolation lasts for the current installation only. Other processes retain their own policies.

Use a private, trusted destination directory with one writer. The installer creates a unique temporary file there, checks every chunk, flushes and syncs, then re-reads the exact plaintext length and digest before renaming. The QEMU RAM disk cannot demonstrate power-loss durability. The package uses a shared secret and provides no version rollback prevention, firmware signing infrastructure or protection against a compromised guest. Both virtual devices share the same host.

## Reproduce the fault experiment

Follow the [Arm prerequisites](AARCH64.md). With the SDP environment and QEMU available, use a new directory and an existing public key as in the Arm build instructions.

```bash
set -e
work=$(mktemp -d)
VCRYPTO_ADMISSION_LAB=1 scripts/mkimage-aarch64.sh "$work/lab" --ssh-ident="$HOME/.ssh/id_ed25519.pub"
node scripts/demo-pair.cjs --resilience "$work/lab/output/ifs.bin" "$work/run.log"
node tests/check-resilience.cjs "$work/run.log"
```

Set `QEMU_ARM` to the emulator path if needed. The runner creates a new 512 MiB Arm guest with two virtual devices, no NIC and no external disk. The recorded images used the local QNX 8.0 Arm IFS recipe rebuilt with `mkifs`. Only the separate lab image contains the test wrappers. For compile checks use `make ARCH=aarch64le admission-tests` and `make ARCH=x86_64 admission-tests`. The binaries for fault injection live under `build/admission/<arch>/`. Keep them out of deployments.
