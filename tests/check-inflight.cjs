#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a transcript of scripts/inflight.sh: several data requests in the device at once
 * (devc-vcrypto -q, docs/INFLIGHT.md). Node.js 20+, no packages. This checks the saved text only.
 *   node tests/check-inflight.cjs [evidence/inflight-run.log]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

// the driver starts the script makes, in order: depth tests at 4 and 8, the suite at 4,
// five alternating throughput pairs, the latency pair
const PLAN = [4, 8, 4, 1, 4, 1, 4, 1, 4, 1, 4, 1, 4, 1, 4];
const SUITE = { watch: 5, malformed: 54, session: 17, io: 9, 'conc 6 150': 3, 'kill 10': 1, 'storm 1000': 1, prio: 2 };

function sections(text) {
  const out = [];
  let cur = null;
  for (const l of text.split('\n')) {
    const m = l.match(/^=== driver: devc-vcrypto -K -q (\d+) ===$/);
    if (m) { cur = { q: +m[1], lines: [] }; out.push(cur); continue; }
    if (/^=== /.test(l)) { cur = null; continue; }      // another part (the fault-injection driver)
    if (cur) cur.lines.push(l);
  }
  return out;
}
function one(s, re, what) {
  const hits = s.lines.filter(l => re.test(l));
  if (hits.length !== 1) throw Error(`-q ${s.q}: expected exactly one ${what}, found ${hits.length}`);
  return hits[0].match(re);
}
function after(s, head, re, what) {
  const i = s.lines.indexOf(head);
  if (i < 0) throw Error(`-q ${s.q}: "${head}" is missing`);
  const hit = s.lines.slice(i + 1, i + 4).find(l => re.test(l));
  if (!hit) throw Error(`-q ${s.q}: ${what} missing after "${head}"`);
  return hit.match(re);
}
const median = a => { const s = [...a].sort((x, y) => x - y), n = s.length; return n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2; };

function check(raw) {
  const text = raw.replace(/\r/g, '').replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '');
  if (!/^QNX \S+ 8\.0\.0 .* x86_64$/m.test(text)) throw Error('missing QNX 8.0 x86_64 banner');
  if (/\bFAIL\b/.test(text)) throw Error('a failed check is in the transcript');
  if (/driver did not start/.test(text)) throw Error('a driver start failed');
  if (!/^inflight: finished$/m.test(text)) throw Error('the run did not finish');
  const S = sections(text);
  if (S.map(s => s.q).join() !== PLAN.join()) throw Error(`driver starts -q ${S.map(s => s.q).join(',')} differ from the plan`);
  for (const s of S) {
    one(s, /^pci .* irq \d+ \(MSI-X, 2 vectors, interrupt service thread\)$/, 'MSI-X interrupt line');
    one(s, /^startup AES-CBC: PASS \(\d+ requests, \d+ bytes\)$/, 'passed start-up check');
    const inf = s.lines.filter(l => /^in flight +: /.test(l));
    if (s.q === 1 && inf.length) throw Error('-q 1 shows an in-flight line');
    if (s.q > 1 && !inf.length) throw Error(`-q ${s.q}: no in-flight line`);
    if (s.q > 1 && !new RegExp(`^in flight +: at most ${s.q} \\(-q\\), now 0, `).test(inf[0])) throw Error(`-q ${s.q}: the driver reports another depth`);
  }
  const r = { depth: {} };

  // 1. vcadv depth at -q 4 and -q 8
  for (const s of S.slice(0, 2)) {
    for (let i = 1; i <= 9; i++) one(s, new RegExp(`^\\[PASS\\] D${i} `), `passed D${i}`);
    one(s, /^summary: 9 pass, 0 fail$/, 'summary of 9 passed checks');
    if (+one(s, /^\[PASS\] D1 .*: depth (\d+), now 0,/, 'depth')[1] !== s.q) throw Error(`-q ${s.q}: D1 reports another depth`);
    one(s, /^\[PASS\] D2 .*: 12 threads x 100 requests: 1200 correct, 0 mismatches, 0 errors$/, '1200 correct results');
    const d3 = one(s, /^\[PASS\] D3 .*: peak (\d+) of (\d+); (\d+) of (\d+) requests were submitted while others were in flight$/, 'overlap');
    const [peak, depth, overlapped, total] = d3.slice(1).map(Number);
    if (depth !== s.q || peak < 2 || peak > depth || overlapped < 1 || total !== 1200) throw Error(`-q ${s.q}: D3 shows no overlap (${d3[0]})`);
    one(s, /^\[PASS\] D4 .*: errors (\d+) -> \1, watchdog (\d+) -> \2, in flight now 0$/, 'no errors, no watchdog');
    const d5 = one(s, /^\[PASS\] D5 .*: (\d+) clients killed in 8 rounds; afterwards 50\/50 correct, sessions (\d+) \(start \2\), in flight 0, errors (\d+) -> \3$/, 'kills');
    one(s, /^\[PASS\] D6 .*: destroy rc=0\(No error\), (\d+) correct before it, 0 mismatches, 0 errors, then rc=2; device errors (\d+) -> \2$/, 'destroy under load');
    one(s, /^\[PASS\] D7 .*: (\d+) correct, then rc=9; finished=1, in flight 0$/, 'close under load');
    const d8 = one(s, /^\[PASS\] D8 .*: priority 30: 300\/300 correct, slowest (\d+) us; (\d+) priority-10 clients: (\d+) correct; kept slot used (\d+) times, (\d+) waits for a slot$/, 'urgent client under load');
    if (+d8[2] !== s.q + 2 || +d8[3] < 1) throw Error(`-q ${s.q}: D8 did not load the device`);
    one(s, /^\[PASS\] D9 .*: sessions (\d+) \(start \1\), in flight 0, errors 0, watchdog 0$/, 'clean end');
    r.depth[s.q] = { peak, overlapped, killed: +d5[1], kept: +d8[4] };
  }

  // 2. the adversarial tests, vccombo and the fuzzer at -q 4
  const s2 = S[2];
  r.suite = 0;
  for (const [t, n] of Object.entries(SUITE)) {
    const m = after(s2, `--- vcadv ${t}`, /^summary: (\d+) pass, 0 fail$/, 'a summary without failures');
    if (+m[1] !== n) throw Error(`vcadv ${t}: ${m[1]} checks, expected ${n}`);
    r.suite += n;
  }
  after(s2, '--- vccombo 4000 65536', /^\[PASS\] combine message with 4000 parts rejected, driver alive$/, 'vccombo result');
  const fz = after(s2, '--- vcfuzz 60000 20261210 4', /^summary: 5 pass, 0 fail \((\d+) messages in total, seed 20261210\)$/, 'fuzzer summary');
  r.fuzz = +fz[1];
  const i = s2.lines.indexOf('--- the driver afterwards');
  const tail = s2.lines.slice(i);
  if (i < 0 || !tail.some(l => /^sessions open +: 0$/.test(l)) || !tail.some(l => /^errors +: 0$/.test(l)) ||
      !tail.some(l => /^completions +: \d+ at once, \d+ woken by interrupt, 0 by the lost-interrupt watchdog, 0 by spin \(-s\)$/.test(l)) ||
      !tail.some(l => /^in flight +: at most 4 \(-q\), now 0, peak [2-4]; /.test(l))) throw Error('the driver afterwards: not clean');

  // 3. throughput, alternating -q 1 and -q 4
  const rate = { 1: { 65536: [], 4096: [] }, 4: { 65536: [], 4096: [] } };
  for (const s of S.slice(3, 13)) {
    for (const len of [65536, 4096]) {
      const m = after(s, `--- vcbench rate 5 4 ${len} at -q ${s.q}`,
        new RegExp(`^rate: 4 client\\(s\\) x ${len}-byte requests for 5\\.\\d s: (\\d+) requests, (\\d+) requests/s, [\\d.]+ MB/s, failed 0$`), 'a rate without failures');
      rate[s.q][len].push(+m[2]);
    }
  }
  r.rate = {};
  for (const len of [65536, 4096]) {
    const a = median(rate[1][len]), b = median(rate[4][len]);
    if (!(b > a)) throw Error(`${len}-byte requests: the median at -q 4 (${b}/s) is not above -q 1 (${a}/s)`);
    r.rate[len] = { q1: a, q4: b, gain: Math.round((b / a - 1) * 100), pairs: rate[1][len].map((x, k) => rate[4][len][k] > x).filter(Boolean).length };
  }

  // 4. the price: latency of a priority-30 client and background requests in between
  r.load = {};
  for (const s of S.slice(13)) {
    const m = after(s, `--- vcbench load 1000 4 at -q ${s.q}`, /^priority 30, alone +n=1000 +min +[\d.]+ +median +([\d.]+) +p99 +([\d.]+) +max +[\d.]+ us +failed 0$/, 'latency alone');
    const l = one(s, /^priority 30, 4 x prio-10 load n=1000 +min +[\d.]+ +median +([\d.]+) +p99 +([\d.]+) +max +([\d.]+) us +failed 0$/, 'latency under load');
    const c = one(s, /^priority 30, counted +n=1000 +background requests in between: 0: (\d+), 1: (\d+), 2: (\d+), 3\+: (\d+) \(max (\d+)\)$/, 'requests in between');
    if ([1, 2, 3, 4].reduce((x, k) => x + +c[k], 0) !== 1000) throw Error(`-q ${s.q}: the counts in between do not add up to 1000`);
    one(s, /^errors +: 0$/, 'no device errors');
    one(s, /^completions +: \d+ at once, \d+ woken by interrupt, 0 by the lost-interrupt watchdog, 0 by spin \(-s\)$/, 'no watchdog completions');
    r.load[s.q] = { aloneMedian: +m[1], median: +l[1], p99: +l[2], max: +l[3], between3plus: +c[4], betweenMax: +c[5] };
    if (s.q === 4) {
      const u = one(s, /^in flight +: at most 4 \(-q\), now 0, peak 4; .*; (\d+) waits for a slot, (\d+) urgent$/, 'kept slot count');
      if (+u[2] < 1) throw Error('-q 4 under load: the kept slot was never used');
      r.load[4].urgent = +u[2];
    }
  }

  // 5. completions on the wrong MSI-X vector at -q 4: only the watchdog finds them
  const f = text.split('=== driver: vc-msix-fault -q 4, completions routed to the configuration vector ===\n')[1];
  if (!f) throw Error('the wrong-vector part is missing');
  const F = { q: 4, lines: f.split('\n') };
  one(F, /^LAB msix: completions are routed to the configuration vector \(IRQ \d+\)$/, 'the injected fault');
  one(F, /^pci .* irq \d+ \(MSI-X, 2 vectors, interrupt service thread\)$/, 'MSI-X with two vectors');
  after(F, '--- vcbench rate 5 4 4096 with completions on the wrong vector', /^rate: 4 client\(s\) x 4096-byte requests for 5\.\d s: \d+ requests, \d+ requests\/s, [\d.]+ MB\/s, failed 0$/, 'a rate without failures');
  after(F, '--- vctest kat and cross 5', /^KAT: 0 failed$/, 'known answers');
  one(F, /^errors +: 0$/, 'no device errors');
  const w = one(F, /^completions +: (\d+) at once, (\d+) woken by interrupt, (\d+) by the lost-interrupt watchdog, 0 by spin \(-s\)$/, 'completion counters');
  if (+w[2] !== 0 || +w[3] < 20) throw Error(`wrong vector: ${w[2]} woken by interrupt, ${w[3]} by the watchdog`);
  const wq = one(F, /^in flight +: at most 4 \(-q\), now 0, peak (\d+);/, 'in-flight line');
  r.wrongVector = { watchdog: +w[3], atOnce: +w[1], peak: +wq[1] };
  return r;
}

function main() {
  const file = process.argv[2] || path.join(__dirname, '..', 'evidence', 'inflight-run.log');
  const text = fs.readFileSync(file, 'utf8');
  const r = check(text);
  const mutations = [
    t => t.replace(/summary: 9 pass, 0 fail/, 'summary: 8 pass, 1 fail'),
    t => t.replace(/^\[PASS\] D6 .*\n/m, ''),
    t => t.replace(/(\[PASS\] D3 [^\n]*: peak )\d+/, '$11'),
    t => t.replace(/(\[PASS\] D3 [^\n]*; )\d+( of 1200)/, '$10$2'),
    t => t.replace(/(--- vcbench load 1000 4 at -q 4[\s\S]*?waits for a slot, )\d+( urgent)/, '$10$2'),
    t => t.replace(/(--- vcbench load 1000 4 at -q 4[\s\S]*?woken by interrupt, )0( by the lost-interrupt watchdog)/, '$13$2'),
    t => t.replace(/(LAB msix: completions are routed[^\n]*\n[\s\S]*?completions +: \d+ at once, )0( woken by interrupt)/, '$15$2'),
    t => t.replace(/(rate: 4 client\(s\) x 65536-byte [^\n]*)failed 0/, '$1failed 3'),
    t => t.replace(/=== driver: devc-vcrypto -K -q 4 ===/, '=== driver: devc-vcrypto -K -q 1 ==='),
    t => t.replace(/(--- the driver afterwards[\s\S]*?), 0 by the lost-interrupt watchdog/, '$1, 2 by the lost-interrupt watchdog'),
    t => t.replace(/(--- vcadv conc 6 150\n[\s\S]*?summary: )3 pass/, '$12 pass'),
    t => t.replace(/(--- vcbench rate 5 4 65536 at -q 4\nrate: [^:]*: \d+ requests, )\d+/g, '$1100'),
    t => t.replace(/^inflight: finished\n/m, ''),
    t => t.replace(/x86_64\n/, 'x86_32\n'),
  ];
  let rejected = 0;
  for (const [k, f] of mutations.entries()) {
    const t = f(text);
    if (t === text) throw Error(`mutation ${k + 1} did not change the transcript`);
    try { check(t); } catch { rejected++; continue; }
    throw Error(`mutation ${k + 1} was not rejected`);
  }
  const g = r.rate;
  console.log(`PASS several requests in the device: vcadv depth 9/9 at -q 4 and -q 8 (peak ${r.depth[4].peak} and ${r.depth[8].peak}; ` +
    `${r.depth[4].overlapped} and ${r.depth[8].overlapped} of 1200 requests submitted while others were in flight; ` +
    `${r.depth[4].killed + r.depth[8].killed} clients killed with requests in the device), ` +
    `${r.suite} adversarial checks, vccombo and ${r.fuzz} fuzzed messages at -q 4 with 0 errors and 0 watchdog completions; ` +
    `4 clients, median of 5 alternating runs: 64 KiB ${g[65536].q1} -> ${g[65536].q4} requests/s (+${g[65536].gain} %, faster in ${g[65536].pairs} of 5 pairs), ` +
    `4 KiB ${g[4096].q1} -> ${g[4096].q4} requests/s (+${g[4096].gain} %, ${g[4096].pairs} of 5); ` +
    `priority-30 client under load: median ${r.load[1].median} -> ${r.load[4].median} us, p99 ${r.load[1].p99} -> ${r.load[4].p99} us, ` +
    `background requests in between at most ${r.load[1].betweenMax} -> ${r.load[4].betweenMax}, kept slot used ${r.load[4].urgent} times; ` +
    `completions on the wrong MSI-X vector: ${r.wrongVector.watchdog} found by the watchdog, none woken, results correct. ` +
    `${rejected} altered transcripts rejected. This checks the saved text only.`);
}

try { main(); } catch (e) { console.error(`FAIL ${e.message}`); process.exit(1); }
