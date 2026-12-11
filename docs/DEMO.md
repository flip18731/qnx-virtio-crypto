# Demo video (< 3 min)

The video is rendered, not screen-recorded: [`video/render.html`](../video/render.html) plays
back terminal output that was recorded on the QNX target (`video/rec/*.tsv`, one line per
output line with its timestamp) and `video/build.js` turns it into frames. Every terminal line
in the video comes from such a recording; captions and callouts are added on top. The title card
says so. All recordings were made on 11 Dec 2026; the video is 2:57 long. They were made just before the driver's interrupt thread moved from `InterruptAttachEvent()` to `InterruptAttachThread()`, so the status line on screen reads `irq 10` without the method that the current driver prints after it. The same scenes were run again with the current driver; see `evidence/`. The code
excerpts in "Under the hood" are cut from the sources at build time.

Rules for the video:
- Nothing on screen shows a licence key, serial number, e-mail address or home path.
- No timing on screen. The QNX non-commercial licence (s. 4.6(i)) forbids publishing
  performance evaluations of QNX software; the driver's own timing is in
  `evidence/bench-run.log` instead. Counts, pass/fail results and ratios are shown.
- QNX OS 8.0 is visible within the first 20 seconds.

To re-record a scene on the target:

```sh
bash scripts/demo.sh N | while IFS= read -r l; do printf '%s\t%s\n' "$EPOCHREALTIME" "$l"; done > video/rec/sceneN.tsv
```

## Chapters

| # | chapter | source | what it shows |
|---|---|---|---|
| – | Hook | `demo.sh 7` | The driver is killed twice during an OTA install; the installed image is still bit-exact |
| – | Context | drawn | Cars run several OSes as VMs; virtio-crypto is the standard device; no public QNX OS 8.0 driver found |
| 01 | Driver | `demo.sh 1` | `1af4:1054` found by libpci, `/dev/vcrypto` mode 0660 owned by uid 100, the status page with interrupt-driven completions |
| 02 | Correctness | `demo.sh 2` | NIST SP 800-38A vectors, then random requests compared with OpenSSL |
| 03 | qcrypto | `demo.sh 3` | One tag in `qcrypto.conf` moves a program onto the device |
| – | Under the hood | source code | Least privilege (`procmgr_ability`), the safe retry in the plugin |
| 04 | OTA | `demo.sh 7` | Authenticated first, decrypted on the device, two crashes, stale session reclaimed, same SHA-256, a flipped byte rejected. The video stops after the first tampering test; the second one (a byte changed after the HMAC check) is in `evidence/demo-run.log` |
| 05 | SLM | `demo.sh 8` | QNX System Launch and Monitor restarts the driver; 150 of 150 round trips; orderly stop |
| 06 | Robustness | `demo.sh 6` | Adversarial checks, quotas, combine messages, fuzzer invariants F1–F5 |
| 07 | vcguard | `demo.sh 9` | Hoarders starve a new client (KAT fails) without containment and not with it; every alert says why; the guard runs as uid 101 |
| 08 | AArch64 | `demo-aarch64.sh 1 2` | The same driver on Arm over virtio-mmio, same checks |
| – | Outro | drawn | What is shipped, what is next |

Scenes 4 (crash recovery without SLM) and 5 (real-time: interrupt counters and priority
inheritance, `vcadv prio`) are not in the video; their output is in
[`evidence/demo-run.log`](../evidence/demo-run.log), together with all other scenes.

Scene 10 (two ECUs, `scripts/demo-ecu.sh run` after `scripts/start-ecu-pair.ps1` and
`scripts/demo-ecu.sh setup`) was added after the video was rendered and is not in it yet. Its
output is in [`evidence/ecu-run.log`](../evidence/ecu-run.log). To record it for the video:

```sh
bash scripts/demo-ecu.sh run | while IFS= read -r l; do printf '%s\t%s\n' "$EPOCHREALTIME" "$l"; done > video/rec/scene10.tsv
```
