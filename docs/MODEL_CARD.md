# Model card: vcguard

| | |
|---|---|
| Model | Ensemble of an autoencoder (20-8-3-8-20, tanh, 407 parameters) over 16 window features plus 4 temporal-memory features (EWMA, α = 0.2) and a Mahalanobis distance, both one-class |
| Task | Flag 500 ms windows of a client's use of `/dev/vcrypto` that do not look like normal use |
| Output | One score per client and window: the larger of (autoencoder error / its threshold) and (Mahalanobis distance / its threshold). Above 1 = anomalous. A counterfactual explanation: the fewest features that, at their usual value, make the window normal |
| Acts by | Evidence counter (+1 / −0.5) per client; at 2 and 6, tighten-only limits enforced by the driver |
| Code | [`tools/vcguard.c`](../tools/vcguard.c) (record, train, eval, run, selftest, info) |
| Runs on | QNX OS 8.0, x86_64; built for AArch64 and part of the AArch64 image, but every vcguard result here is from x86_64 under QEMU |
| Version | Model format `VCGUARD3`, model version 1 |

## Intended use

A second line of defence for a shared crypto service in one ECU: notice a client
that misuses the service within the hard limits, such as session churn, hoarding
across processes, probing or descriptor abuse, and limit that client while the others keep
working. The model never grants anything. Its worst case is too-strict limits on
the processes of one program (per-program evidence) for their lifetime, and lowered
thread priorities for a high-priority client at level 2.

**Not intended** as an intrusion detection system for the vehicle, as a replacement
for the driver's validation and quotas, or for any decision that loosens a limit.

## Training data

- Windows of the project's own normal clients, recorded on the target by
  `vcguard record`. These are vcdemo (loop and check), vctest (known answers and cross-check),
  vcota installs (normal and with a slow flash), clients running alone and
  concurrently, clients at priority 25, 30 and 40, slow clients (one round trip a second),
  and the status page being read (cat, grep, head). 838 windows.
- No abusive traffic is used for training or for choosing thresholds.
- 80 % of the processes train, 20 % calibrate. The split is by process, and the seed
  chooses it.
- The recordings are not published. They contain request volumes measured under
  QEMU, which the QNX non-commercial licence does not allow to publish.

## Evaluation

A separate recording of the normal clients plus abusive and test clients. Full tables are in
[`AI.md`](AI.md#results) and [`evidence/vcguard/`](../evidence/vcguard/).

- Model: seed 2, the first of seeds 1–5 that passes its own load checks on this recording.
  Seed 1 was refused (a canary was not flagged) and seed 4 fails the input self-test; both
  because the calibration split put unusual normal processes on one side. See AI.md.
- Normal processes contained: 0 of 14 (vcdemo, vctest, vcota, short-lived readers), for each
  accepted seed.
- Abusive processes contained: ab-churn, ab-squat, ab-scan, ab-fds, ab-hoard (4 processes),
  ab-prio, 2 of 3 vcfuzz and 1 of 3 vcadv (the other two vcadv processes last one or two
  windows).
- Baselines, each under the same per-process evidence rule: three hand-written rules
  (written knowing the attacks) miss ab-fds, ab-prio and every vcadv process; max-|z| misses
  ab-prio and every vcadv process; rules OR max-|z| combined miss ab-prio and vcadv.
- Attacks written after the model was frozen: pulse, slowscan, leak contained; forkchurn
  14 of 15 processes. The combination of rules and max-|z| contains these four as well.
  mimic and cipherchurn are contained by the autoencoder with seeds 2 and 3 only, and seed 3
  also contains a legitimate idle client: **not reliable**.
- One normal application left out of training: vcota is not flagged, **vctest is
  contained**.
- Without the QNX priority features ab-prio is no longer contained.
- Live: a new client during hoarding fails without containment (2 KAT failures) and
  succeeds with it (0). A false-positive soak with 24 normal client runs contains nothing.

## Limitations and risks

- **Small, synthetic, single-platform data.** The model is not meant to be
  shipped as is. Each deployment records its own normal traffic and trains on the
  target (`vcguard train`).
- **Workload drift, measured.** A legitimate application that is not in the training data
  can be limited (vctest, when left out). Every application of the ECU belongs in the
  normal recording; a new one runs with `vcguard run -n` (report only) until the model is
  retrained. The floors (≥ 1 session, ≥ 5 requests/s) keep a wrongly limited client
  working in a degraded mode, and the alert names it.
- **False positives are sticky.** Limits stay until the process exits. Tighten-only is
  deliberate, because a compromised guard must not be able to raise anything, but it
  means a wrongly limited process has to be restarted.
- **Unseen behaviour is suspect.** An earlier model, trained without `grep` and without
  slow clients, contained `grep` reading the status page and a legitimate client sending
  one request a second. Both classes are now in the normal recording; the next gap will
  look the same.
- **Behaving like a legitimate application is not reliably detected** (cipherchurn, mimic: caught
  only with some seeds), and so does
  renaming the binary for every process (per-program evidence is by name). Such a
  client is bounded only by the driver's static session quota (64 per process).
- **Thresholds depend on the calibration split.** With this little data one seed in five
  was refused and one failed the self-test. The load checks keep such a model from being
  used; they do not make the accepted ones equally good.
- **The two parts.** On the held-out recording the Mahalanobis part alone contains the same
  processes as the ensemble; the autoencoder adds the unreliable mimic and cipherchurn
  catches (see [`seeds2.log`](../evidence/vcguard/seeds2.log)).

## Safety properties (checked by `vcguard selftest` and the loader)

Bounded, branch-free inference; non-finite or out-of-range input is flagged, never
passed; deterministic scores; parameters finite; thresholds below the static score
bound; model sealed (AES-256-CBC + HMAC-SHA256) and installed through the device;
version rollback refused; least privilege at run time. See
[`AI.md`](AI.md#safety-contract).
