# Model card: vcguard

| | |
|---|---|
| Model | Ensemble of an autoencoder (16-8-3-8-16, tanh, 339 parameters) and a Mahalanobis distance, both one-class |
| Task | Flag 500 ms windows of a client's use of `/dev/vcrypto` that do not look like normal use |
| Output | One score per client and window: the larger of (autoencoder error / its threshold) and (Mahalanobis distance / its threshold). Above 1 = anomalous. A counterfactual explanation: the fewest features that, at their usual value, make the window normal |
| Acts by | Evidence counter (+1 / −0.5) per client; at 2 and 6, tighten-only limits enforced by the driver |
| Code | [`tools/vcguard.c`](../tools/vcguard.c) (record, train, eval, run, selftest, info) |
| Runs on | QNX OS 8.0, x86_64; built for AArch64 and part of the AArch64 image, but every vcguard result here is from x86_64 under QEMU |
| Version | Model format `VCGUARD2`, model version 1 |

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
  and the status page being read (cat, grep, head). About 760 windows.
- No abusive traffic is used for training or for choosing thresholds.
- 80 % of the processes train, 20 % calibrate. The split is by process, and the seed
  chooses it.
- The recordings are not published. They contain request volumes measured under
  QEMU, which the QNX non-commercial licence does not allow to publish.

## Evaluation

A separate recording of the normal clients plus abusive and test clients. Full tables are in
[`AI.md`](AI.md#results) and [`evidence/vcguard/`](../evidence/vcguard/).

- Normal processes contained: 0 of 10, for each of 5 seeds.
- Abusive processes contained: all of ab-churn, ab-squat, ab-scan, ab-fds and
  ab-hoard (8 processes), 3 of 3 vcfuzz and 3 of 5 vcadv, for each of 5 seeds.
- Not contained with seed 1: ab-prio (high priority at normal volume; see limitations).
  Seeds 2, 3 and 5 contain it.
- Baselines, each under the same per-process evidence rule: the Mahalanobis distance
  alone misses ab-churn. Three hand-written rules (written knowing the attacks) miss
  ab-fds and every vcadv process; max-|z| misses churn and hoarding; rules OR max-|z|
  combined contain 1 of 5 vcadv.
- Attacks written after the model was frozen: slowscan and leak contained, pulse not
  (38 % of its windows flagged, the evidence decays between bursts; the rules catch it).
  A process-rotating churn (forkchurn): 12 of 15 processes contained, max-|z| and the
  Mahalanobis part alone 0 of 15. Rules OR max-|z| contain pulse, leak and forkchurn, but
  not slowscan: three of six each, not the same three.
  **Not detected:** cipherchurn, which does what the legitimate `vctest cross` does, and
  mimic, which stays inside normal use.
- One normal application left out of training: vcota is not flagged, **vctest is
  contained** (2 of 2 processes).
- Live: a new client during hoarding fails without containment (2 KAT failures) and
  succeeds with it (0).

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
- **Behaving like a legitimate application evades it** (cipherchurn), and so does
  renaming the binary for every process (per-program evidence is by name). Such a
  client is bounded only by the driver's static session quota (64 per process).
- **Priority abuse at normal volume is invisible** to these features, by design (see
  [`AI.md`](AI.md#what-the-numbers-say-honestly)).
- **Mimicry works.** ab-mimic and ab-cipherchurn stay inside normal use and are not
  detected; the hard limits still apply to them.
- **The two parts.** On the held-out recording the Mahalanobis part alone contains the same
  processes as the ensemble. On the process-rotating attack the autoencoder carries the
  detection (see [`seeds2.log`](../evidence/vcguard/seeds2.log) for how stable that is
  across seeds).

## Safety properties (checked by `vcguard selftest` and the loader)

Bounded, branch-free inference; non-finite or out-of-range input is flagged, never
passed; deterministic scores; parameters finite; thresholds below the static score
bound; model sealed (AES-256-CBC + HMAC-SHA256) and installed through the device;
version rollback refused; least privilege at run time. See
[`AI.md`](AI.md#safety-contract).
