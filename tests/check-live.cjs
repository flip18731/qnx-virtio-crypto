#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks one recorded run of the live scenario (scripts/live.sh record, docs/LIVE.md):
 * the scenario's own log, and the terminal recording, which is replayed here to read
 * what the dashboard showed while the scenario ran.
 * Node.js 20+, no packages. This checks the saved files only.
 *   node tests/check-live.cjs [evidence/live-run.log [evidence/live-run.cast]]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { Term, parseCast } = require(path.join(__dirname, '..', 'video', 'term.js'));

function acts(text) {
  const out = {};
  let cur = null;
  for (const l of text.replace(/\r/g, '').split('\n')) {
    const m = l.match(/^=== (\d)\. (.+) ===$/);
    if (m) { cur = { n: +m[1], title: m[2], lines: [] }; if (out[cur.n]) throw Error(`act ${cur.n} appears twice`); out[cur.n] = cur; continue; }
    if (cur) cur.lines.push(l);
  }
  return out;
}
function one(a, re, what) {
  const hits = a.lines.filter(l => re.test(l));
  if (hits.length !== 1) throw Error(`act ${a.n}: expected exactly one ${what}, found ${hits.length}`);
  return hits[0].match(re);
}
function after(a, cmd, what) {          // the lines printed by one command of the scenario
  const i = a.lines.findIndex(l => l.startsWith('$ ') && cmd.test(l));
  if (i < 0) throw Error(`act ${a.n}: command not found: ${what}`);
  const out = [];
  for (let k = i + 1; k < a.lines.length && !/^(\$ |>>> )/.test(a.lines[k]); k++) if (a.lines[k].trim()) out.push(a.lines[k]);
  return out;
}

function checkLog(text) {
  const A = acts(text), r = {};
  for (let n = 1; n <= 6; n++) if (!A[n]) throw Error('missing act ' + n);
  if (/\bFAIL\b/.test(text) || /No space left|: not found|Permission denied|cannot /i.test(text)) throw Error('a failure is reported in the log');

  // 1: an unprivileged process with its interrupt threads and one ability
  const th = after(A[1], /pidin -p devc-vcrypto -f aNUbhp/, 'thread list').filter(l => /devc-vcrypto/.test(l))
    .map(l => l.trim().split(/\s+/));          // pid, name, uid, tid, thread name, priority
  if (th.length !== 4 || new Set(th.map(t => t[0])).size !== 1) throw Error('act 1: expected four threads of one driver process');
  if (th.some(t => t[2] !== '100')) throw Error('act 1: the driver does not run as uid 100');
  const prio = Object.fromEntries(th.map(t => [t[4], t[5]]));
  if (prio['vcrypto-irq'] !== '63f' || prio['vcrypto-cfg'] !== '10f')
    throw Error('act 1: expected the completion thread at 63 FIFO and the configuration thread at 10 FIFO');
  const ab = after(A[1], /pidin -p devc-vcrypto -f k/, 'ability list').filter(l => l.trim());
  if (ab.length !== 1 || !/^\s*interrupt\s+RNL-$/.test(ab[0])) throw Error('act 1: expected exactly one ability left: interrupt');
  one(A[1], /^\[PASS\] F\.2\.1 CBC-AES128 +encrypt ok, decrypt ok$/, 'AES-128-CBC known answer');
  one(A[1], /^\[PASS\] F\.2\.5 CBC-AES256 +encrypt ok, decrypt ok$/, 'AES-256-CBC known answer');
  r.driverPid = +th[0][0];

  // 2: three ways in
  one(A[2], /^cross-check: 0\/450 requests failed$/, 'cross-check through the driver API');
  const q = after(A[2], /vcdemo check \| grep -c PASS/, 'qcrypto check');
  if (q.length < 1 || q[0] !== '12') throw Error('act 2: expected 12 qcrypto checks to pass');
  one(A[2], /^vcdevcr all: 16 checks, 0 failed: PASS$/, '/dev/crypto result');
  const ssl = one(A[2], /^3 MiB encrypted in (\d+) device requests: identical to OpenSSL in software$/, 'OpenSSL engine result');
  // the engine sends 4 KiB pieces: 768 for 3 MiB, and one for the padding block
  if (+ssl[1] !== 769) throw Error(`act 2: ${ssl[1]} device requests for 3 MiB, expected 769`);

  // 3: priorities
  one(A[3], /^priority 50: cross-check: 0\/1200 requests failed {3}priority 30: cross-check: 0\/1200 requests failed$/, 'result of the two prioritised clients');
  one(A[3], /^\[PASS\] P1 client at priority 30: measured driver thread priority 30:/, 'P1');
  one(A[3], /^\[PASS\] P2 client at priority 7: measured driver thread priority 7:/, 'P2');
  one(A[3], /^summary: 2 pass, 0 fail$/, 'priority summary');

  // 4: two kills, both clients complete, two restarts with reclaimed sessions
  const segv = A[4].lines.indexOf('$ slay -s SEGV devc-vcrypto'), kill = A[4].lines.indexOf('$ slay -s KILL devc-vcrypto');
  if (segv < 0 || kill < segv) throw Error('act 4: expected SIGSEGV, then SIGKILL');
  one(A[4], /^qcrypto client: +360 round trips, 0 failed$/, 'qcrypto client result');
  one(A[4], /^\/dev\/crypto client: vcdevcr loop: 1 checks, 0 failed: PASS$/, '/dev/crypto client result');
  const sup = after(A[4], /grep -e exited -e reclaimed sup\.log/, 'supervisor log');
  const want = [/^vcrypto-supervise: devc-vcrypto exited \(status 139\), restart #1$/, /^devc-vcrypto: reclaimed [1-9]\d* stale device session\(s\) of a previous instance$/,
    /^vcrypto-supervise: devc-vcrypto exited \(status 137\), restart #2$/, /^devc-vcrypto: reclaimed [1-9]\d* stale device session\(s\) of a previous instance$/];
  if (sup.length !== 4 || !want.every((re, i) => re.test(sup[i]))) throw Error('act 4: expected two restarts, each reclaiming stale sessions');

  // 5: the guard contains the hoarders; without the guard the fail-safe quota holds
  one(A[5], /^KAT: 0 failed$/, 'new client during the abuse');
  one(A[5], /^the normal client: 400 round trips, 0 failed$/, 'normal client result');
  const an = one(A[5], /^vcguard: ANOMALY pid (\d+) \(ab-hoard\) score ([\d.]+) x threshold/, 'anomaly verdict');
  if (!(+an[2] > 1)) throw Error('act 5: anomaly score is not above the threshold');
  one(A[5], /^ +why: /, 'explanation of the verdict');
  const gk = A[5].lines.indexOf('$ slay -s KILL vcguard');
  const held = A[5].lines.map((l, i) => [i, l.match(/^vcabuse hoard: pid (\d+) holds (\d+) session\(s\), then refused$/)]).filter(x => x[1]);
  if (gk < 0 || held.length !== 2 || held.some(([i, m]) => i < gk || m[2] !== '2'))
    throw Error('act 5: after the guard is killed, two clients must be held at 2 sessions');
  r.flagged = +an[1];

  // 6: totals
  const rq = +one(A[6], /^requests +: (\d+)$/, 'request total')[1];
  one(A[6], /^errors +: 0$/, 'error total of 0');
  const c = one(A[6], /^completions +: (\d+) at once, (\d+) woken by interrupt, 0 by the lost-interrupt watchdog$/, 'completions without the watchdog');
  if (rq === 0 || +c[1] + +c[2] < rq) throw Error('act 6: fewer completions than requests');
  r.requests = rq; r.completions = +c[1] + +c[2];
  return r;
}

function checkCast(text, log) {
  const cast = parseCast(text);
  if (cast.cols !== 100 || cast.rows !== 34) throw Error(`recording is ${cast.cols}x${cast.rows}, expected 100x34`);
  const term = new Term(cast.cols, cast.rows);
  const r = { seconds: cast.events.length ? cast.events[cast.events.length - 1][0] : 0, updates: cast.events.length,
    pids: [], downs: 0, gaps: [], limited: new Set(), capped: new Set(), served: new Set(), acts: new Set(), msix: 0, total: 0 };
  let down = false, lastScreen = '';
  for (const [, data] of cast.events) {
    term.feed(data);
    const s = term.text();
    if (s === lastScreen) continue;
    lastScreen = s;
    const L = s.split('\n');
    if (!/^ devc-vcrypto {2}virtio-crypto driver/.test(L[0])) continue;       // not the dashboard
    const pid = L[0].match(/pid (\d+) · up /);
    if (pid && r.pids[r.pids.length - 1] !== +pid[1]) r.pids.push(+pid[1]);
    const isDown = / DRIVER DOWN /.test(L[0]);
    if (isDown && !down) r.downs++;
    down = isDown;
    for (const l of L) {
      let m;
      if (/^ IRQ /.test(l)) { if (/MSI-X, 2 vectors, interrupt service thread · priority 63/.test(l)) r.msix++; else if (!isDown) throw Error('recording: IRQ line without MSI-X: ' + l.trim()); }
      if ((m = l.match(/^ DONE BY .* watchdog (\S+)/)) && m[1] !== '0') throw Error('recording: a completion was found by the watchdog');
      if ((m = l.match(/^ WORK .* total ([\d,]+) requests.* errors (\S+)/))) { if (m[2] !== '0') throw Error('recording: the dashboard shows device errors'); r.total = +m[1].replace(/,/g, ''); }
      if ((m = l.match(/^ *(\d+) +(\S+) +(\d+)→(\d+) /))) {
        if (m[3] !== m[4]) throw Error(`recording: ${m[2]} sent at priority ${m[3]} but was served at ${m[4]}`);
        r.served.add(m[2] + '@' + m[3]);
      }
      if ((m = l.match(/^ *(\d+) +ab-hoard .* 1\/1 .* LIMITED /))) r.limited.add(m[1]);
      if ((m = l.match(/^ *(\d+) +vcabuse .* 2\/2 .* at fail-safe quota$/))) r.capped.add(m[1]);
      if ((m = l.match(/driver is back as pid \d+, about (\d+) ms after pid \d+ was gone/))) { if (!r.gaps.includes(+m[1])) r.gaps.push(+m[1]); }
      if ((m = l.match(/^ === (\d)\. /))) r.acts.add(+m[1]);
      if (/SILENT: fail-safe quota of 2 session\(s\) per process in force/.test(l)) r.failsafe = true;
      if (/restarts seen 2/.test(l)) r.restarts2 = true;
    }
  }
  if (!r.msix) throw Error('recording: the dashboard never showed the MSI-X line');
  if (r.downs !== 2 || r.pids.length !== 3 || !r.restarts2) throw Error(`recording: expected two outages and three driver processes, saw ${r.downs} and ${r.pids.length}`);
  if (r.gaps.length !== 2 || r.gaps.some(g => g > 3000)) throw Error('recording: expected two measured restart gaps below 3 s, saw ' + r.gaps.join(', '));
  for (const w of ['vctest@50', 'vctest@30', 'vcdemo@10', 'vcguard@50'])
    if (!r.served.has(w)) throw Error('recording: no client row for ' + w.replace('@', ' at priority '));
  if (r.limited.size !== 4) throw Error(`recording: ${r.limited.size} hoarding processes shown as LIMITED, expected 4`);
  if (!r.failsafe || r.capped.size < 2) throw Error('recording: the fail-safe quota was not shown in force');
  for (let n = 1; n <= 6; n++) if (!r.acts.has(n)) throw Error('recording: act ' + n + ' never appeared on the screen');
  if (log) {
    if (r.pids[0] !== log.driverPid) throw Error('recording and log are from different runs (driver pid)');
    if (!r.limited.has(String(log.flagged))) throw Error('recording and log are from different runs (flagged pid)');
    if (r.total !== log.requests) throw Error(`the dashboard's last total (${r.total}) is not the log's (${log.requests})`);
  }
  return r;
}

if (require.main === module) {
  const ev = path.join(__dirname, '..', 'evidence');
  const logFile = process.argv[2] || path.join(ev, 'live-run.log');
  const castFile = process.argv[3] || logFile.replace(/\.log$/, '.cast');
  const logText = fs.readFileSync(logFile, 'utf8'), castText = fs.readFileSync(castFile, 'utf8');
  const log = checkLog(logText), rec = checkCast(castText, log);
  console.log({ ...log, seconds: +rec.seconds.toFixed(1), screenUpdates: rec.updates, driverPids: rec.pids, restartGapsMs: rec.gaps,
    limited: [...rec.limited].map(Number), atFailSafeQuota: rec.capped.size });
  let rejected = 0, total = 0;
  const muts = [
    t => t.replace(/^cross-check: 0\/450/m, 'cross-check: 1/450'),
    t => t.replace(/^12$/m, '11'),
    t => t.replace(/^vcdevcr all: 16 checks, 0 failed: PASS$/m, 'vcdevcr all: 16 checks, 1 failed: FAIL'),
    t => t.replace(/in 769 device requests/, 'in 0 device requests'),
    t => t.replace(/^ +interrupt +RNL-$/m, '$&\n              io  RNL-'),
    t => t.replace(/vcrypto-irq +63f/, 'vcrypto-irq           10r'),
    t => t.replace(/^(\d+ devc-vcrypto +)100( +1 )/m, '$10$2'),
    t => t.replace(/^qcrypto client: +360 round trips, 0 failed$/m, 'qcrypto client:     360 round trips, 3 failed'),
    t => t.replace(/^vcrypto-supervise: devc-vcrypto exited \(status 137\), restart #2\n/m, ''),
    t => t.replace(/^the normal client: 400 round trips, 0 failed$/m, 'the normal client: 400 round trips, 42 failed'),
    t => t.replace(/holds 2 session\(s\), then refused/, 'holds 64 session(s), then refused'),
    t => t.replace(/^errors +: 0$/m, 'errors         : 2'),
    t => t.replace(/0 by the lost-interrupt watchdog/, '17 by the lost-interrupt watchdog'),
    t => t.replace(/^=== 3\. [^\n]*\n/m, ''),
    t => t.replace(/^\[PASS\] P2 /m, '[FAIL] P2 '),
  ];
  for (const mut of muts) { const t = mut(logText); if (t === logText) continue; total++; try { checkLog(t); } catch { rejected++; } }
  const cmuts = [
    t => t.replace(/watchdog \\u001b\[0m\\u001b\[32m0/g, 'watchdog \\u001b[0m\\u001b[32m7'),
    t => t.replace(/ LIMITED /g, ' limited '),
    t => t.replace(/DRIVER DOWN/g, 'DRIVER SLOW'),
    t => t.replace(/50→50/g, '50→10'),
    t => t.replace(/MSI-X, 2 vectors/g, 'INTx'),
    t => t.replace(/at fail-safe quota/g, 'ok'),
  ];
  for (const mut of cmuts) { const t = mut(castText); if (t === castText) continue; total++; try { checkCast(t, log); } catch { rejected++; } }
  if (rejected !== total || total < 18) { console.error(`FAIL only ${rejected} of ${total} altered files rejected`); process.exit(1); }
  console.log(`PASS live run: six acts in the log; the replayed recording shows MSI-X, 0 watchdog completions, 0 device errors, two outages with measured gaps, every client served at its own priority, four processes LIMITED, the fail-safe quota in force. ${rejected} altered files rejected. This checks the saved files only.`);
}
module.exports = { checkLog, checkCast };
