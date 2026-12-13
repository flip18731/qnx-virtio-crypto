#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a strategy-matrix transcript (tests/strategy-guest.sh) and prints the
 * comparison table. Node.js 20+, no packages. This checks the saved text only.
 *   node tests/check-strategy.cjs [evidence/strategy-run.log]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const FAULTS = ['healthy', 'exit-before', 'exit-after', 'error-status', 'wrong-a', 'wrong-b', 'wrong-both', 'latent-spare', 'a-gone'];
const STRATEGIES = ['single', 'standby', 'adaptive', 'dual'];
// What each strategy is expected to do. "refused" always means: nothing published,
// the previous image kept.
const EXPECT = {
  'healthy':      { single: 'installed', standby: 'installed', adaptive: 'installed', dual: 'installed' },
  'exit-before':  { single: 'installed', standby: 'installed', adaptive: 'installed', dual: 'installed' },
  'exit-after':   { single: 'installed', standby: 'installed', adaptive: 'installed', dual: 'installed' },
  'error-status': { single: 'installed', standby: 'installed', adaptive: 'installed', dual: 'installed' },
  'wrong-a':      { single: 'refused',   standby: 'installed', adaptive: 'installed', dual: 'installed' },
  'wrong-b':      { single: 'installed', standby: 'installed', adaptive: 'installed', dual: 'installed' },
  'wrong-both':   { single: 'refused',   standby: 'refused',   adaptive: 'refused',   dual: 'refused' },
  'latent-spare': { single: 'installed', standby: 'refused',   adaptive: 'installed', dual: 'installed' },
  'a-gone':       { single: 'refused',   standby: 'installed', adaptive: 'installed', dual: 'refused' },
};
// The exact fault and reaction events each case must show, in log order (the
// installer's lines first, then the driver's LAB lines). pid and timing values are
// removed. A result without its injected fault, or with an unexpected reaction, fails.
const A = '/dev/vcrypto-a';
const ok = 'VERIFIED chunks=33';
const EVENTS = {
  'healthy': { single: [ok], standby: [ok], adaptive: [ok], dual: [ok] },
  'exit-before': {
    single:  ['RECOVER lane=' + A + ' chunk=2', ok, 'LAB exit before device request=2'],
    standby: ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB exit before device request=2'],
    adaptive: ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB exit before device request=2'],
    dual:    ['RECOVER lane=' + A + ' chunk=2', ok, 'LAB exit before device request=2'] },
  'exit-after': {
    single:  ['RECOVER lane=' + A + ' chunk=2', ok, 'LAB lost completed=2 replied=1'],
    standby: ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB lost completed=2 replied=1'],
    adaptive: ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB lost completed=2 replied=1'],
    dual:    ['RECOVER lane=' + A + ' chunk=2', ok, 'LAB lost completed=2 replied=1'] },
  'error-status': {
    single:  ['RECOVER lane=' + A + ' chunk=2', ok, 'LAB device error status request=2'],
    standby: ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB device error status request=2'],
    adaptive: ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB device error status request=2'],
    dual:    ['RECOVER lane=' + A + ' chunk=2', ok, 'LAB device error status request=2'] },
  'wrong-a': {
    single:  ['REFUSE chunk=2 digest mismatch, no second device', 'LAB flip request=2 status=0'],
    standby: ['ISOLATE lane=A chunk=2 reason=digest', ok, 'LAB flip request=2 status=0'],
    adaptive: ['ISOLATE lane=A chunk=2 reason=digest', ok, 'LAB flip request=2 status=0'],
    dual:    ['ISOLATE lane=A chunk=2 reference=verified', 'REPAIR lane=B chunk=2 bytes=32768', ok, 'LAB flip request=2 status=0'] },
  'wrong-b': {
    single:  [ok], standby: [ok], adaptive: [ok],
    dual:    ['ISOLATE lane=B chunk=2 reference=verified', 'REPAIR lane=A chunk=2 bytes=32768', ok, 'LAB flip request=2 status=0'] },
  'wrong-both': {
    single:  ['REFUSE chunk=2 digest mismatch, no second device', 'LAB flip request=2 status=0'],
    standby: ['ISOLATE lane=A chunk=2 reason=digest', 'REFUSE chunk=3 digest mismatch on both devices', 'LAB flip request=2 status=0', 'LAB flip request=2 status=0'],
    adaptive: ['ISOLATE lane=A chunk=2 reason=digest', 'ISOLATE lane=B chunk=3 reason=digest', 'REFUSE chunk=3 no device produced a verified answer', 'LAB flip request=2 status=0', 'LAB flip request=2 status=0'],
    dual:    ['REFUSE chunk=2 digest mismatch', 'LAB flip request=2 status=0', 'LAB flip request=2 status=0'] },
  'latent-spare': {
    single:  ['RECOVER lane=' + A + ' chunk=5', ok, 'LAB exit before device request=5'],
    standby: ['TAKEOVER chunk=5 reason=A-error', 'REFUSE chunk=5 digest mismatch on both devices', 'LAB exit before device request=5', 'LAB flip-all request=1 status=0'],
    adaptive: ['TAKEOVER chunk=5 reason=A-error', 'ISOLATE lane=B chunk=5 reason=digest', 'RECOVER lane=' + A + ' chunk=5', ok,
              'LAB exit before device request=5', 'LAB flip-all request=1 status=0'],
    // dual repairs chunk 1 on A, so A's request 6 is chunk 5, the same chunk as above
    dual:    ['ISOLATE lane=B chunk=1 reference=verified', 'REPAIR lane=A chunk=1 bytes=32768', 'RECOVER lane=' + A + ' chunk=5', ok,
              'LAB flip-all request=1 status=0', 'LAB exit before device request=6'] },
  'a-gone': {
    single:   ['REFUSE device=A chunk=2', 'LAB exit before device request=2'],
    standby:  ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB exit before device request=2'],
    adaptive: ['TAKEOVER chunk=2 reason=A-error', ok, 'LAB exit before device request=2'],
    dual:     ['REFUSE device=A chunk=2', 'LAB exit before device request=2'] },
};
// Device requests per install as [A, B]. single and dual are deterministic. For
// standby only the total is fixed: how soon A is used again after its restart depends
// on timing, so the split between A and B may differ in a rerun.
const COST = {
  'healthy':      { single: [33, 0], standby: 33, adaptive: 33, dual: [33, 33] },
  'exit-before':  { single: [34, 0], standby: 34, adaptive: 34, dual: [34, 33] },
  'exit-after':   { single: [34, 0], standby: 34, adaptive: 34, dual: [34, 33] },
  'error-status': { single: [34, 0], standby: 34, adaptive: 34, dual: [34, 33] },
  'wrong-a':      { single: [2, 0],  standby: 34, adaptive: 34, dual: [2, 34] },
  'wrong-b':      { single: [33, 0], standby: 33, adaptive: 33, dual: [34, 2] },
  'wrong-both':   { single: [2, 0],  standby: 4,  adaptive: 4,  dual: [2, 2] },
  'latent-spare': { single: [34, 0], standby: 6,  adaptive: 35, dual: [35, 1] },
  'a-gone':       { single: [2, 0],  standby: 34, adaptive: 34, dual: [2, 2] },
};
// Every request carries one 32 KiB chunk, except the final padding chunk of 16 bytes.
const bytesFit = (req, bytes) => {
  // at most two requests per device carry the padding chunk (a retry or a repair)
  for (let k = 0; k <= Math.min(req, 2); k++) if ((req - k) * 32768 + k * 16 === bytes) return true;
  return false;
};
const EVENT = /^(LAB|TAKEOVER|ISOLATE|REPAIR|RECOVER|REFUSE|VERIFIED)\b/;
const norm = l => l.startsWith('VERIFIED') ? 'VERIFIED chunks=' + (l.match(/ chunks=(\d+)/) || [, '?'])[1]
  : l.replace(/ pid=\d+/g, '').replace(/ us=\d+$/, '');

function check(text) {
  if (!/^QNX .+QEMU_virt aarch64le$/m.test(text)) throw Error('missing Arm guest banner');
  if (!/^STRATEGY COMPLETE$/m.test(text)) throw Error('run did not complete');
  if (/^STRATEGY FAIL/m.test(text)) throw Error('guest reported a failure');
  const src = text.match(/^SOURCE ([0-9a-f]{64})$/m);
  if (!src) throw Error('missing source digest');
  const lines = text.split('\n');
  const rows = {};
  let cost = null, n = 0, events = [];
  for (const l of lines) {
    let m;
    if (EVENT.test(l)) events.push(norm(l));
    if ((m = l.match(/^COST strategy=(\w+) requests_a=(\d+) requests_b=(\d+) bytes_a=(\d+) bytes_b=(\d+)$/)))
      cost = { s: m[1], a: +m[2], b: +m[3], ba: +m[4], bb: +m[5] };
    if ((m = l.match(/^RESULT fault=([\w-]+) strategy=(\w+) outcome=(installed|refused) image=(matches-source|previous-kept)$/))) {
      const [, f, s, o, img] = m;
      if (!FAULTS.includes(f) || !STRATEGIES.includes(s)) throw Error('unknown case ' + l);
      if ((o === 'installed') !== (img === 'matches-source')) throw Error('outcome and image disagree: ' + l);
      if (!cost || cost.s !== s) throw Error('missing COST line before ' + l);
      rows[f] ??= {};
      if (rows[f][s]) throw Error('duplicate ' + l);
      const want = EVENTS[f][s];
      if (JSON.stringify(events) !== JSON.stringify(want))
        throw Error(`${f}/${s}: events ${JSON.stringify(events)}, expected ${JSON.stringify(want)}`);
      if ((o === 'installed') !== events.includes(ok)) throw Error('outcome without VERIFIED/REFUSE: ' + l);
      if ((f === 'wrong-b' && s !== 'dual') && cost.b !== 0) throw Error('B used in ' + l);
      const c = COST[f][s];
      if (Array.isArray(c) ? (cost.a !== c[0] || cost.b !== c[1]) : cost.a + cost.b !== c)
        throw Error(`${f}/${s}: requests A=${cost.a} B=${cost.b}, expected ${JSON.stringify(c)}`);
      if (!bytesFit(cost.a, cost.ba) || !bytesFit(cost.b, cost.bb)) throw Error(`${f}/${s}: byte counts do not fit the requests`);
      // an installed 1 MiB image needs every padded byte (1048592) from some device
      if (o === 'installed' && cost.ba + cost.bb < 1048592) throw Error(`${f}/${s}: too few bytes for an installed image`);
      rows[f][s] = { outcome: o, requests: cost.a + cost.b, a: cost.a, b: cost.b };
      cost = null; n++; events = [];
    }
  }
  if (n !== FAULTS.length * STRATEGIES.length) throw Error(`expected ${FAULTS.length * STRATEGIES.length} results, got ${n}`);
  for (const f of FAULTS) for (const s of STRATEGIES) {
    const r = rows[f][s];
    if (r.outcome !== EXPECT[f][s]) throw Error(`${f}/${s}: ${r.outcome}, expected ${EXPECT[f][s]}`);
  }
  // A healthy 1 MiB update is 33 chunks (32 full + the padding block). Single and
  // standby must use one device request per chunk, dual two.
  const h = rows.healthy;
  if (h.single.requests !== 33 || h.standby.requests !== 33 || h.adaptive.requests !== 33 || h.dual.requests !== 66)
    throw Error('unexpected healthy request counts');
  return rows;
}

function table(rows) {
  const out = ['| Fault | ' + STRATEGIES.join(' | ') + ' |', '|---' + '|---'.repeat(STRATEGIES.length) + '|'];
  for (const f of FAULTS) out.push(`| ${f} | ` + STRATEGIES.map(s =>
    `${rows[f][s].outcome}, ${rows[f][s].requests} req`).join(' | ') + ' |');
  return out.join('\n');
}

if (require.main === module) {
  const file = process.argv[2] || path.join(__dirname, '..', 'evidence', 'strategy-run.log');
  const text = fs.readFileSync(file, 'utf8');
  const rows = check(text);
  console.log(table(rows));
  // negative controls: altered transcripts must fail
  let rejected = 0;
  const muts = [
    t => t.replace(/outcome=refused image=previous-kept/, 'outcome=installed image=matches-source'),
    t => t.replace(/outcome=installed image=matches-source/, 'outcome=refused image=previous-kept'),
    t => t.replace(/^STRATEGY COMPLETE$/m, ''),
    t => t.replace(/^RESULT .*\n/m, ''),
    t => t.replace(/requests_a=33/, 'requests_a=30'),
    t => t.replace(/^COST .*\n/m, ''),
    t => t.replace(/strategy=standby outcome=installed/, 'strategy=standby outcome=refused'),
    // every injected fault and every reaction removed (the other review's test)
    t => t.split('\n').filter(l => !/^(LAB|TAKEOVER|ISOLATE|REPAIR|RECOVER)\b/.test(l)).join('\n'),
    t => t.replace(/^LAB flip request=2 status=0\n/m, ''),
    t => t.replace(/^ISOLATE lane=B/m, 'ISOLATE lane=A'),
    t => t.replace(/^TAKEOVER .*\n/m, ''),
    t => t.replace(/^RECOVER .*\n/m, ''),
    t => t.replace(/^LAB lost .*\n/m, ''),
    // costs: the other review's 35 -> 999 test, a moved request, altered bytes
    t => t.replace(/requests_a=35 /, 'requests_a=999 '),
    t => t.replace(/requests_a=34 requests_b=2 /, 'requests_a=33 requests_b=3 '),
    t => t.replace(/bytes_b=65536/, 'bytes_b=65537'),
    // the third review's tests: zero verified chunks, a 1 MiB install claiming 528 bytes
    t => t.replace(/^VERIFIED pid=(\d+) chunks=33/m, 'VERIFIED pid=$1 chunks=0'),
    t => t.replace(/requests_a=33 requests_b=0 bytes_a=1048592/, 'requests_a=33 requests_b=0 bytes_a=528'),
  ];
  for (const mut of muts) { const t = mut(text); if (t === text) continue; try { check(t); } catch { rejected++; } }
  console.log(`PASS ${FAULTS.length * STRATEGIES.length} results match the expected outcomes and fault events. ${rejected} altered transcripts rejected. This checks the saved text only.`);
}
module.exports = { check, table };
