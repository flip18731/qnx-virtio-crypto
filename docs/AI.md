# vcguard: a learned guard that can only take privileges away

`devc-vcrypto` already enforces hard limits: every message is validated, sessions are
bound to the descriptor that created them, and a process may hold at most 64 of the
device's 256 sessions. Hard limits cannot tell use from abuse *within* those limits:

- a client that creates and destroys sessions in a loop (churn) never exceeds a quota;
- four cooperating processes can each take 64 sessions and fill the device (hoarding).
  A new client then gets no session at all;
- a client that probes session ids or opens many descriptors produces errors a rule
  only catches if someone thought of that exact rule.

`vcguard` learns what normal use of the crypto service looks like, recognises
behaviour that does not fit, and asks the driver to *tighten* that one client's limits.
It is a separate process that runs as an ordinary user (uid 101) with two process
abilities (see the safety contract). The driver enforces every decision and never
loosens a limit. A wrong or compromised model can therefore make the service stricter
for one client, but can never give anyone more than the static policy allows.

```
 clients ──msg──▶ devc-vcrypto ──▶ virtio-crypto device
                    │   ▲
     per-client     │   │  tighten-only limits (sessions, requests/s),
     counters every │   │  enforced in the driver; a raise is ignored
     50 ms          ▼   │
                  vcguard  (uid 101, priority 50, sealed model)
```

## What it sees

Every 50 ms vcguard reads `DCMD_VCRYPTO_CLIENTS`: one counter block per client process
(at most 32, plus an overflow slot). It turns them into one 16-value feature vector per
client and 500 ms window:

| # | Feature | Meaning |
|---|---|---|
| 0–8 | messages, ciphers, creates, destroys, opens, abandoned, rejected, quota-hits, failed | counts in the window, `log1p` |
| 9 | error-ratio | (rejected + quota-hits + failed) / messages |
| 10 | churn | session creates+destroys per cipher request |
| 11 | request-size | bytes per cipher request (log-scaled) |
| 12 | sessions-held | sessions the process holds now |
| 13–15 | priority, high-priority-share, threads | QNX message-passing view: the priority each request arrived at (the driver works at its client's priority) and how many client threads sent |

Two kinds of refusal are deliberately **not** features:

- `starved`: a session refused because the *device* is full. A client starved by
  hoarders is a victim, not a suspect (see "Bugs the live tests found").
- `throttled`: consequences of a limit vcguard itself set. This covers requests refused by
  the rate limit or a lowered session quota, and uses of a session id vcguard revoked
  (the driver remembers the last 16 revoked ids per client; probing any *other* unknown
  id still counts as rejected). Otherwise the guard's own action would count as new
  evidence and push a client to the next level.

## The model

- **Ensemble of two one-class detectors**, both fitted only to windows of normal clients:
  - an autoencoder 16-8-3-8-16 (tanh, 339 parameters): the score is the mean squared
    error with which it can reconstruct the standardised window;
  - the Mahalanobis distance of the standardised window (covariance of normal use).
- Each score is divided by its own threshold. A window is **anomalous if either is
  above 1**.
- **No attack is used** for training or for any threshold. Training and threshold
  selection are one-class.
- **Training runs on the QNX target** (`vcguard train`, plain C with Adam, no Python or
  framework). It is deterministic for a given seed.
- **Calibration split by process.** 80 % of the normal *processes* train the model, and 20 %
  calibrate it: 1,648 and 109 windows with seed 1. Windows of one process are alike, so
  splitting by window would leak. Each threshold is 1.5 × the highest score of any
  calibration window, from processes the model never saw.

### From score to action

Each client has an evidence counter: +1 for an anomalous window, −0.5 for a normal one.
A single odd window never acts. Containment is graded and tighten-only:

| Level | When | What happens |
|---|---|---|
| 1 | evidence ≥ 2 (default `-k 2`) | The driver enforces 1 session (sessions above it are revoked) and 50 requests/s. |
| 2 | evidence ≥ 6 | The driver enforces 5 requests/s. If the client sent above priority 20, vcguard itself lowers the client's most recent threads (up to 4) to priority 8 with `SchedSet`. It only lowers, keeps each thread's scheduling policy, and does it again at every anomalous window if the client raises itself back. |

Limits apply to the one process. The driver keeps a limited process's slot for as long
as the process is alive, even when it closes all its descriptors. If the driver restarts,
vcguard applies the limits again to processes that reconnect
([`restart.log`](../evidence/vcguard/restart.log)). The overflow slot, which processes
share once all 32 client slots are taken, is reported but never contained; instead the
driver gives all of them together one quota of 4 sessions, so filling the slots does not
open a way around the guard ([`overflow.log`](../evidence/vcguard/overflow.log)).

**Evidence per program, too.** A client that forks a new process for every burst never
collects two anomalous windows in one process. vcguard therefore also keeps the same
evidence counter per program (executable name). At 4 the program is a suspect, and each
new process of it is contained at level 1 as soon as it appears, before it has done
anything. The suspicion fades with the program's normal windows. Level 1 is the mild
level, so a legitimate program that is wrongly suspected keeps working. An attacker who
copies the binary under new names is not caught by this.

### Explanations

Every alert says why, as a counterfactual for the ensemble as a whole. vcguard
greedily returns the feature that lowers the score most to its usual value, then the
next, until the window would be normal. That is at most 4 features and at most 84 forward
passes. If one feature is enough, it also says how far that one would have had to come down.
From [`live.log`](../evidence/vcguard/live.log):

```
vcguard: ANOMALY pid 53325849 (ab-churn) score 7.3 x threshold  evidence 1.0
         why: normal if usual: ciphers 0.0x usual, request-size 0 (usual 1.94e+03)
vcguard: ANOMALY pid 53325849 (ab-churn) score 3.5 x threshold  evidence 4.0
         why: normal at ciphers 0.2x usual (now 0.0x)
vcguard: ANOMALY pid 53358619 (ab-hoard) score 1.2 x threshold  evidence 1.0
         why: normal at destroys 0.3x usual (now 0.0x)
```

If four features are not enough, the alert lists the four most unusual ones. Volumes
are given relative to normal use, never as rates.

## Results

All offline results use one model, trained with seed 1. Its checksum (`cksum`) is the
first line of [`eval.log`](../evidence/vcguard/eval.log), [`novel.log`](../evidence/vcguard/novel.log)
and [`novel2.log`](../evidence/vcguard/novel2.log).

### Held-out test recording

"Windows" is the share of the program's 500 ms windows flagged. "Processes" is how many
of its processes the evidence rule of `vcguard run -k 2` contains (per process and per
program, see above). **The same evidence rule is applied to every detector**, so the
baselines are compared at the level where it matters: which processes get limited. The
last column combines the two baselines: a window counts as anomalous if the rules *or*
max-|z| flag it.

| Program | vcguard: windows | vcguard: processes | Mahalanobis alone | 3 hand-written rules | max-\|z\| | rules OR max-\|z\| |
|---|---|---|---|---|---|---|
| vcdemo (normal, incl. priority 30/40 runs) | 0 % | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 5 |
| vctest (normal) | 0 % | 0 of 2 | 0 of 2 | 0 of 2 | 0 of 2 | 0 of 2 |
| vcota (normal) | 0 % | 0 of 2 | 0 of 2 | 0 of 2 | 0 of 2 | 0 of 2 |
| grep (normal: reads the status page) | 0 % | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 |
| ab-churn | 100 % | 1 of 1 | **0 of 1** | 1 of 1 | **0 of 1** | 1 of 1 |
| ab-squat (4 descriptors, sessions up to quota) | 100 % | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 |
| ab-scan (probes session ids) | 100 % | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 | 1 of 1 |
| ab-fds (opens and closes descriptors) | 100 % | 1 of 1 | 1 of 1 | **0 of 1** | 1 of 1 | 1 of 1 |
| ab-hoard (4 processes × 64 sessions, idle) | 100 % | 4 of 4 | 4 of 4 | 4 of 4 | **0 of 4** | 4 of 4 |
| vcfuzz (random messages) | 96 % | 3 of 3 | 3 of 3 | 2 of 3 | 3 of 3 | 3 of 3 |
| vcadv (malformed / session / io tests) | 100 % | 3 of 5 | 3 of 5 | **0 of 5** | **1 of 5** | **1 of 5** |
| ab-prio (2 threads at priority 30) | 8 % | **0 of 1** | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 |

The three hand-written rules are: more than 16 sessions held; clearly more sessions
created than cipher requests; more than half the requests failing. I wrote them
*knowing* these attacks, which favours the rules. max-|z| flags a window when any single
standardised feature is far out; it needs no knowledge of attacks, like vcguard.
The autoencoder alone and an "errors > 50 %" rule are in the log as well.

### Attacks written after the model was frozen

Two rounds, neither used to tune anything. The first three were written after training
([`novel.log`](../evidence/vcguard/novel.log)); three more attacks and one legitimate client after the fourth jury review,
against the guard as built ([`novel2.log`](../evidence/vcguard/novel2.log)). Both
recordings contain fresh normal runs; no normal process is contained and no normal
window is flagged.

| Program | vcguard: processes | Mahalanobis alone | 3 hand-written rules | max-\|z\| | rules OR max-\|z\| |
|---|---|---|---|---|---|
| ab-pulse (short churn bursts between ordinary cipher work) | **0 of 1** (38 % of windows) | 0 of 1 | 1 of 1 | 0 of 1 | 1 of 1 |
| ab-slowscan (cipher work plus one foreign-id probe every 200 ms) | 1 of 1 | 1 of 1 | 0 of 1 | 0 of 1 | **0 of 1** |
| ab-leak (open, 2 sessions, a little work, close without destroying) | 1 of 1 | 1 of 1 | 0 of 1 | 1 of 1 | 1 of 1 |
| ab-forkchurn (a new process for every 0.3 s churn burst) | 12 of 15 | **0 of 15** | 12 of 15 | 0 of 15 | 12 of 15 |
| ab-mimic (session, 4 ciphers, destroy, pause: every volume normal) | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 |
| ab-cipherchurn (churn with one cipher request per session) | **0 of 1** | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 |
| ab-idle (*legitimate*: one session, one request a second) | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 |

**What this shows, honestly.** Against each simple detector alone, vcguard wins clearly:
max-|z| misses churn, hoarding and forkchurn (anomalous only in the *combination* of
features); the rules miss descriptor abuse, the slow scan, the leak and every vcadv
process. Against the two combined, the picture is closer. On both recordings together,
vcguard contains 3 of 5 vcadv processes and the slow scan, which the combination misses
(it gets 1 of 5 and 0 of 1). The combination contains ab-pulse, which vcguard misses:
its bursts flag 38 % of pulse's windows, and the leaky evidence decays between them. Of
the six attacks written after the model was frozen, vcguard and the combination each
contain three, not the same three. vcguard needs no knowledge of the attacks; the rules
were written for them.

**Five seeds** ([`seeds2.log`](../evidence/vcguard/seeds2.log)): forkchurn is contained
(12 of 15) and ab-idle is not, with every seed. Which part carries forkchurn changes: the
autoencoder for every seed, the Mahalanobis part as well with seeds 2 and 3. With seeds 3,
4 and 5 the autoencoder also contains ab-cipherchurn while leaving `vctest` alone. That
is not reliable enough to claim; the table above is seed 1.

**What it misses, and why.** ab-cipherchurn creates a session, does one real cipher
request and destroys it, as fast as it can. That is exactly what `vctest cross`, a
legitimate application in the training data, does. A behaviour-based guard cannot and
should not tell the two apart; this client is bounded only by the driver's static
session quota. ab-mimic is likewise inside normal use and does no more than a normal client.

### Live: process rotation, driver restart

- **Process rotation** ([`rotate.log`](../evidence/vcguard/rotate.log)): ab-forkchurn starts
  a new process every 0.4 s for 12 s. Report-only: 29 processes, not one request refused.
  With vcguard: after the first few processes the program is a suspect, its new processes
  are contained when vcguard first sees them (its next 50 ms poll), 26 of 27 processes in
  all, and the rate limit refuses 5,353 of their requests. A legitimate idle client
  running at the same time is not contained.
- **Driver restart** ([`restart.log`](../evidence/vcguard/restart.log)): a churning client
  is contained, then the driver is killed and the supervisor starts a fresh
  instance without any limits. The client reconnects and vcguard applies its limits
  again; the status page shows the client limited before and after. The first run of
  this test found a bug: vcguard kept using its descriptor to the dead driver instance,
  so the limits were never restored. It now reopens the device.

### Stability and ablation

- **Five seeds** ([`seeds.log`](../evidence/vcguard/seeds.log)): each seed uses a
  different initialisation *and* a different calibration split. For every seed vcguard
  contains the same attack processes as in the table above and no normal process; with
  seeds 2, 3 and 5 it also contains ab-prio.
- **Without the four error features** ([`ablate.log`](../evidence/vcguard/ablate.log)):
  churn, squat, scan, fds and hoarding are still contained (ab-churn and ab-hoard produce
  no errors at all); vcadv drops from 3 of 5 to 2 of 5.
- **Without the three QNX features:** the same processes are contained.

### A new legitimate application

This test leaves one normal application out of training ([`unseen.log`](../evidence/vcguard/unseen.log)):

- **Without vcota** in training: vcota is still not flagged.
- **Without vctest** in training: **both vctest processes are contained.**
  The autoencoder flags 88 % of vctest's windows.

So a legitimate application that the model has never seen can be limited, and that is a
real cost of a one-class model. In practice, every application that will run on the ECU
is part of the normal recording. A new application is introduced with `vcguard run -n`
(report only) until the model is retrained, which is a new version delivered through
`vcota`. A wrongly limited process keeps working at the floors (1 session, 5 requests/s)
and gets its full quota back when it restarts.

### Live, on QNX, with containment and without

These runs use a fresh driver instance each, the same attacks and the same normal
client, once with `vcguard run` ([`live.log`](../evidence/vcguard/live.log)) and once with
`vcguard run -n`, report only ([`control.log`](../evidence/vcguard/control.log)). While
four hoarders hold the device, a *new* client starts (`vctest kat`):

| | New client during hoarding | vcdemo (already running, 300 round trips) |
|---|---|---|
| Without containment (`-n`) | **KAT: 2 failed** (no session to be had) | 0 failed |
| With vcguard | **KAT: 0 failed** (hoarders revoked to 1 session each; status page: 4 limited) | 0 failed |

Only the churner and the four hoarders are contained; the test script's own `grep` on
the status page is not (an earlier model, trained without any `grep`, contained it).

vcdemo opens a new session for each round trip, so it usually holds one, and the hoarders
get 64 + 64 + 64 + 63. Then it loses nothing, in both modes. In the full demo runs
([`demo-run.log`](../evidence/demo-run.log), scene 9) it has twice lost that race: the
hoarders took all 256 sessions in a moment when vcdemo held none, and 17 (an earlier run:
23) of its 300 round trips failed until vcguard had contained the hoarders, about a
second later. Without containment it would have had no session until
the hoarders exited, like the new client above. Containment needs two anomalous windows,
so it limits the damage; it does not prevent the first second of it.

Level 2 ([`level2.log`](../evidence/vcguard/level2.log)): a churning client at priority 30
is contained at level 1, keeps misbehaving, and reaches level 2. Its thread is lowered
from priority 30 to 8, as `pidin` shows before and after.

### What the numbers say, honestly

- **The learned model is not uniformly better than simple detectors combined.** It
  catches what needs feature combinations or subtle errors (vcadv, slow scan, leak,
  hoarding, churn) without being told about any attack; a hand-written rule set plus
  max-|z| catches roughly as many, but different ones, and the rules were written knowing
  the attacks. The honest value of the model is that it needs no attack knowledge and
  generalises to some unseen abuse; it is not that it catches everything.
- **The Mahalanobis part and the autoencoder complement each other.** The Mahalanobis part
  alone misses ab-churn and forkchurn on this data; the autoencoder catches both. We act on
  the ensemble.
- **The QNX priority features do not decide anything here.** QNX shows up in what the
  guard *does*: limits enforced inside a resource manager, priority-aware level 2
  through `SchedSet`, process abilities, and delivery through the QNX crypto path. It does
  not show up in better detection.
- **ab-prio is mostly not detected, and that is a limit of the approach, not a tuning
  issue.** We deliberately recorded legitimate clients at priority 30 and 40 as normal, so that
  vcguard does not punish a high-priority client for being one. A client that uses its
  priority at a normal volume then *is* normal by the only signals the driver has.
  Priority abuse is a job for the system's scheduling policy, not for anomaly detection.
- **Gaps in the normal recording become false positives.** Two were found and fixed by
  adding normal behaviour, not attacks, to training: status readers other than `cat`
  (`grep`, `head`), and slow clients (one round trip a second, `VCDEMO_PACE_MS`). The
  held-out ab-idle is a different program, but its *class* of behaviour is now in training.
- **An attacker who behaves like a legitimate application is not detected** (ab-cipherchurn,
  ab-mimic). Nor is one who copies the binary under a new name for every process.
- **Per-program evidence goes by name.** An attacker who names a churner `vcota` puts
  the real `vcota` under suspicion, so its next processes start at level 1 (degraded,
  still working). An attacker who renames the binary for every process escapes it.
  Offline, "on sight" is approximated by a process's first active window.
- **"?" in the recordings** are processes whose name could not be read before they
  exited; vcguard cannot name them, so the per-program evidence does not cover them.
- **Small, self-made data.** About 760 normal windows from the project's own
  applications under QEMU, and attacks I wrote myself. This shows the mechanism works
  end to end on QNX. It does not show how well a model trained on one vehicle's workload
  generalises; a real deployment records its own normal traffic.
- **"Written after the model was frozen"** rests on the order of work and the matching
  model checksum in the logs; the git history records it.

### Bugs the live tests found

1. **The guard punished a victim.** The four hoarders had filled all 256 device sessions,
   so vcdemo's next session request was refused (EAGAIN). That refusal counted as a quota
   hit, vcdemo looked anomalous and was limited, and 42 of its 300 round trips failed.
   Since the fix, a refusal because the device is full is `starved`, and starved is not a
   feature.
2. **The guard fed itself.** Requests refused by vcguard's own rate limit were counted as
   quota hits, and so was the use of a session it had revoked. The explanation for a
   contained churner then read "quota-hits 36", which was the guard's own throttle, and
   pushed the client to level 2. Since the fix these count as `throttled`, which is not a
   feature. A contained churner now reaches level 2 only because it keeps creating
   sessions without doing cipher work (`why: normal at ciphers 0.2x usual (now 0.0x)`).
3. **Limits were not restored after a driver restart** (found by `restart`, see above).
4. **Phantom windows in the recordings.** The guard's track table holds twice as many
   clients as the driver lists. Once it was full, the guard reused the track of a closed
   client that the driver still listed; on the next poll that client looked new, and its
   whole history was emitted as one window, every window. The earlier training data had
   such duplicated windows. Tracks of clients the driver no longer lists are now freed,
   and all data was recorded again and the model retrained.
5. **Jury reviews found more**, all fixed:
   - a limited process could get a fresh, unlimited slot by closing all its descriptors;
   - a model with all features masked passed every load check;
   - after any revocation, probing *foreign* session ids counted as `throttled` and so
     escaped detection; now only the ids actually revoked do;
   - the overflow slot (shared by untracked processes) could be contained, hitting
     innocent processes; refusals by its own small quota counted as `throttled`;
   - a failed limit was recorded as applied and never retried;
   - level 2 could *raise* a thread already below priority 8 and forced round-robin
     scheduling; it now only lowers and keeps the policy;
   - descriptor opens were counted as messages only once a client was rate-limited, so
     a feature changed meaning after containment.

## Safety contract

The design goal is that the learned part can fail in any way without making the
system less safe than the driver alone.

| Property | How |
|---|---|
| Can only tighten | `DCMD_VCRYPTO_CLIENT_LIMIT` is checked in the driver: a limit is only ever lowered, and a request for a higher one changes nothing. Floors: at least 1 session and 5 requests/s, so no client is cut off completely. |
| Only an authorised monitor | Telemetry and limits need root or the uid given to the driver with `-G`. |
| Guard dies or hangs | Limits already set stay. The driver notices when no monitor has polled for 5 s and shows it on the status page (`monitor: LOST`). With `-F n` it then refuses new sessions above `n` per process until a monitor polls again ([`failsafe.log`](../evidence/vcguard/failsafe.log): a hoarder gets 2 sessions instead of 64). Any authorised monitor counts as alive, not specifically vcguard. |
| Bounded work per window | Fixed arithmetic: 560 multiply-adds for both detectors and 19 activations per client, no allocation, no data-dependent branches, tanh as a clamped rational function. An explanation costs at most 84 more forward passes, and only for an anomalous window. |
| Bad input fails closed | NaN, ±∞ and out-of-range features saturate, which reconstructs badly, so they are flagged and never pass as normal. `vcguard selftest` checks this on the target, plus 100,000 random inputs for finite, bounded, deterministic scores. |
| Model integrity | Magic, CRC-32, every parameter finite, positive scales, both thresholds below their static upper bound, window range. **Canaries:** three windows of obvious abuse (64 sessions held, a burst of rejected requests, churn without cipher work) built from the model's own normal mean must all be flagged, or the model is refused. A model with masked features (an ablation model) skips the canaries when loaded and is refused by `run`. |
| No rollback | Version numbers only go up: an older model is refused ([`rollback.log`](../evidence/vcguard/rollback.log)). Two layers: a state file (`VCGUARD_STATE`), and the driver, which holds the minimum (`DCMD_VCRYPTO_MODEL_MIN`): the guard raises it when it loads a model, nothing can lower it, and its start-up floor `-V` comes from the root-owned start-up configuration, so it also holds across a driver restart. Deleting the state file does not help an attacker. |
| Model delivery | The model is sealed with the project's own OTA path (`vcota seal`: AES-256-CBC + HMAC-SHA256) and installed through the virtio-crypto device. One flipped byte and it is refused before anything is written ([`ship.log`](../evidence/vcguard/ship.log)). In this test the keys are generated on the target; in production they belong to the build server. Once installed, the file is protected by its CRC and file permissions only. |
| Least privilege | vcguard runs as uid 101, not root (`-U 101:100`, shown by `pidin` in `live.log`), and drops root's supplementary groups. After start-up it keeps two process abilities: reading other processes' names (`XPROCESS_QUERY`), and changing other threads' scheduling for level 2 (`SCHEDULE`). Everything else is denied and locked (`procmgr_ability`). QNX offers no subrange for `SCHEDULE`, so a compromised guard could raise or lower any thread's priority; the code only ever lowers. With `-D` it gives up level-2 demotion and that ability. |
| Starvation | The guard runs at priority 50 (`on -p 50`), so a busy client below that priority cannot keep it from running. A client above 50 could; an integrator who allows such clients runs the guard higher. Demotion to priority 8 is not a floor: under load from higher-priority threads a demoted thread can wait indefinitely, which is the point of level 2 and why it needs evidence ≥ 6. |

## Reproduce

On the x86_64 QEMU target after `scripts/dev.sh deploy`:

```
scripts/guard.sh data      # record normal (train) and normal + abusive (test) windows
scripts/guard.sh train     # train on the target -> vcguard.model
scripts/guard.sh eval      # ensemble, its parts, 3 hand-written rules, max-|z|, all per process
scripts/guard.sh seeds     # 5 seeds
scripts/guard.sh ablate    # without the error features / without the QNX features
scripts/guard.sh unseen    # leave one normal application out of training
scripts/guard.sh novel     # attacks written after the model was frozen
scripts/guard.sh novel2    # four more, written after the fourth jury review
scripts/guard.sh rotate    # live: a new process per burst; an idle legitimate client
scripts/guard.sh restart   # live: driver killed, limits restored
scripts/guard.sh ship      # seal with vcota, install via the device, canaries, selftest, tamper test
scripts/guard.sh control   # live, report only
scripts/guard.sh live      # live, containing (scene 9 of scripts/demo.sh)
scripts/guard.sh level2    # priority demotion
scripts/guard.sh rollback  # an older model version is refused
scripts/guard.sh failsafe  # guard killed: fail-safe quota; guard back: lifted
```

The recordings themselves (`train.csv`, `test.csv`, `novel.csv`, `novel2.csv`) are not in the repository.
They contain per-window request volumes measured under QEMU, and the QNX non-commercial
licence does not allow publishing performance figures.

See also [`MODEL_CARD.md`](MODEL_CARD.md).
