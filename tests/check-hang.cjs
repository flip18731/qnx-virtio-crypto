#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a device-hang transcript (tests/hang-guest.sh, docs/SAFETY.md D3).
 * Node.js 20+, no packages. This checks the saved text only.
 *   node tests/check-hang.cjs [evidence/hang-run.log]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const TIMEOUT_US = 5000000;          // the driver's default -t 5000 ms
const CASES = ['recover', 'takeover', 'no-restart'];
const A = '/dev/vcrypto-a';

function blocks(text) {
  const out = {};
  let cur = null;
  for (const l of text.split('\n')) {
    const m = l.match(/^CASE ([\w-]+)( strategy=(\w+))?$/);
    if (m) { cur = { name: m[1], strategy: m[3], lines: [] }; if (m[1] !== 'prepare') out[m[1]] = cur; continue; }
    if (cur) cur.lines.push(l);
  }
  return out;
}

function one(b, re, what) {
  const hits = b.lines.filter(l => re.test(l));
  if (hits.length !== 1) throw Error(`${b.name}: expected exactly one ${what}, found ${hits.length}`);
  return hits[0].match(re);
}
function none(b, re, what) {
  if (b.lines.some(l => re.test(l))) throw Error(`${b.name}: unexpected ${what}`);
}

// Every request carries one 32 KiB chunk, except the final padding chunk of 16 bytes.
const bytesFit = (req, bytes) => {
  for (let k = 0; k <= Math.min(req, 2); k++) if ((req - k) * 32768 + k * 16 === bytes) return true;
  return false;
};
// "SNAP a" followed directly by the replacement driver's status lines.
function snapshot(b) {
  const i = b.lines.indexOf('SNAP a');
  if (i < 0 || b.lines.filter(l => l === 'SNAP a').length !== 1) throw Error(`${b.name}: expected one snapshot of the replacement driver`);
  const [rq, er, st] = b.lines.slice(i + 1, i + 4);
  const m = (rq || '').match(/^requests +: (\d+)$/);
  if (!m || !/^errors +: 0$/.test(er || '') || st !== 'startup AES-CBC: PASS (6 requests, 192 bytes)')
    throw Error(`${b.name}: replacement snapshot incomplete`);
  return +m[1];
}

function check(text) {
  if (!/^QNX .+QEMU_virt aarch64le$/m.test(text)) throw Error('missing Arm guest banner');
  if (!/^HANG COMPLETE$/m.test(text) || /^HANG FAIL/m.test(text)) throw Error('run did not complete');
  const src = text.match(/^SOURCE ([0-9a-f]{64})$/m);
  if (!src) throw Error('missing source digest');
  const all = blocks(text), res = {};
  for (const c of CASES) {
    const b = all[c];
    if (!b) throw Error('missing case ' + c);
    const want = { recover: 'single', takeover: 'adaptive', 'no-restart': 'single' }[c];
    if (b.strategy !== want) throw Error(`${c}: strategy ${b.strategy}, expected ${want}`);
    // the injected fault and the driver's own, unchanged reaction
    one(b, /^LAB hang request=3 pid=\d+$/, 'injected hang at request 3');
    one(b, /^LAB hang: doorbell suppressed, the device never sees this request$/, 'suppressed doorbell');
    one(b, /^devc-vcrypto: error: device timeout on queue 0 - device marked broken$/, 'driver timeout');
    one(b, /^devc-vcrypto: error: exiting after device failure$/, 'driver exit after the failure');
    one(b, /^DRIVER A exit=1$/, 'driver exit status 1');
    const [, waited] = one(b, new RegExp(`^TIMEOUT lane=${A} chunk=3 waited_us=(\\d+)$`), 'installer timeout record');
    if (+waited < TIMEOUT_US || +waited > TIMEOUT_US + 2000000)
      throw Error(`${c}: waited ${waited} us, not the driver's 5 s timeout`);
    const client = one(b, /^CLIENT pid=(\d+)$/, 'installer PID')[1];
    const prev = one(b, /^PREVIOUS ([0-9a-f]{64})$/, 'previous image digest')[1];
    const [, name, outcome, image] = one(b, /^RESULT case=([\w-]+) outcome=(installed|refused) image=([0-9a-f]{64})$/, 'result');
    if (name !== c) throw Error(`${c}: result is labelled ${name}`);
    const [, cs, ca, cb, ba, bb] = one(b, /^COST strategy=(\w+) requests_a=(\d+) requests_b=(\d+) bytes_a=(\d+) bytes_b=(\d+)$/, 'cost record');
    if (cs !== want) throw Error(`${c}: cost record is for ${cs}`);
    const qa = +ca, qb = +cb;
    if (!bytesFit(qa, +ba) || !bytesFit(qb, +bb)) throw Error(`${c}: byte counts do not fit the requests`);
    if (want === 'single') none(b, /^(TAKEOVER|ISOLATE)/, 'second device');
    const r = { waitedUs: +waited, outcome };
    if (c === 'no-restart') {
      if (outcome !== 'refused' || image !== prev) throw Error(`${c}: must refuse and keep the previous image`);
      one(b, /^REFUSE device=A chunk=3$/, 'refusal');
      one(b, /^SNAP a absent$/, 'no driver on A');
      none(b, /^(VERIFIED|INSTALLED2|RECOVER|TAKEOVER|ISOLATE)/, 'installation or takeover');
      // chunks 1 and 2, then the stuck chunk 3; nothing on B
      if (qa !== 3 || qb !== 0) throw Error(`${c}: requests A=${qa} B=${qb}, expected 3 and 0`);
    } else {
      if (outcome !== 'installed' || image !== src[1]) throw Error(`${c}: installed image must match the source`);
      const v = one(b, /^VERIFIED pid=(\d+) chunks=33 /, 'verified install');
      if (v[1] !== client) throw Error(`${c}: installer PID changed (${client} -> ${v[1]})`);
      one(b, /^INSTALLED2 readback=verified bytes=1048576$/, 'readback');
      one(b, /^startup AES-CBC: PASS \(6 requests, 192 bytes\)$/, 'replacement driver self-test');
      none(b, /^REFUSE/, 'refusal');
      const snapA = snapshot(b);
      if (c === 'recover') {
        const [, us] = one(b, new RegExp(`^RECOVER lane=${A} chunk=3 us=([1-9]\\d*)$`), 'recovery on A');
        r.recoverUs = +us; r.totalUs = +waited + +us;
        none(b, /^TAKEOVER/, 'takeover');
        if (!/ recoveries=1$/.test(v.input)) throw Error(`${c}: expected exactly one recovery`);
        // A: chunks 1-2, the stuck chunk 3, its retry and chunks 4-33 = 34; the
        // replacement served the retry and chunks 4-33 = 31
        if (qa !== 34 || qb !== 0) throw Error(`${c}: requests A=${qa} B=${qb}, expected 34 and 0`);
        if (snapA !== 31) throw Error(`${c}: replacement served ${snapA} requests, expected 31`);
      } else {
        one(b, /^TAKEOVER chunk=3 reason=A-error$/, 'takeover by B');
        none(b, /^RECOVER/, 'wait for A');
        // 34 requests in all: chunks 1-2 and the stuck chunk 3 on A, then one per chunk.
        // How many chunks the replacement on A takes back depends on timing.
        const t = v.input.match(/ takeovers=(\d+) isolations=0 recoveries=0$/);
        if (!t) throw Error(`${c}: verified line lacks takeover counters`);
        if (qa < 3 || qb < 1 || qa + qb !== 34 || +t[1] !== qb || snapA !== qa - 3)
          throw Error(`${c}: requests A=${qa} B=${qb}, takeovers=${t[1]}, replacement=${snapA} do not add up`);
      }
    }
    res[c] = r;
  }
  return res;
}

if (require.main === module) {
  const file = process.argv[2] || path.join(__dirname, '..', 'evidence', 'hang-run.log');
  const text = fs.readFileSync(file, 'utf8');
  const r = check(text);
  console.log(r);
  let rejected = 0, total = 0;
  const muts = [
    t => t.replace(/^devc-vcrypto: error: device timeout.*\n/m, ''),
    t => t.replace(/^DRIVER A exit=1$/m, 'DRIVER A exit=0'),
    t => t.replace(/waited_us=5\d{6}/, 'waited_us=120000'),
    t => t.replace(/^LAB hang: doorbell.*\n/m, ''),
    t => t.replace(/^CLIENT pid=(\d+)$/m, (_, p) => 'CLIENT pid=' + (+p + 1)),
    t => t.replace(/^RESULT case=no-restart outcome=refused/m, 'RESULT case=no-restart outcome=installed'),
    t => t.replace(/^SNAP a absent$/m, 'SNAP a'),
    t => t.replace(/^TAKEOVER chunk=3 reason=A-error\n/m, ''),
    t => t.replace(/^startup AES-CBC: PASS.*\n/m, ''),
    t => t.replace(/^HANG COMPLETE$/m, ''),
    t => t.replace(/^INSTALLED2 readback=verified bytes=1048576$/m, 'INSTALLED2 readback=verified bytes=528'),
    // the six from the second review
    t => t.replace(/requests_a=3 requests_b=31 bytes_a=98304 bytes_b=983056/, 'requests_a=3 requests_b=0 bytes_a=98304 bytes_b=0'),
    t => t.replace(/^(VERIFIED pid=\d+ chunks=33) recoveries=1$/m, '$1 recoveries=0').replace(/^requests +: 31$/m, 'requests       : 0'),
    t => t.replace(/^RESULT case=recover /m, 'RESULT case=takeover '),
    t => t.split('\n').filter(l => !l.startsWith('COST ')).join('\n'),
    t => t.replace(/^SNAP a\nrequests +: 31\nerrors +: 0\n/m, ''),
    t => t.replace(/^REFUSE device=A chunk=3$/m, 'TAKEOVER chunk=3 reason=A-error\nREFUSE device=A chunk=3'),
  ];
  for (const mut of muts) { const t = mut(text); if (t === text) continue; total++; try { check(t); } catch { rejected++; } }
  if (rejected !== total) { console.error(`FAIL only ${rejected} of ${total} altered transcripts rejected`); process.exit(1); }
  console.log(`PASS 3 hang cases: real driver timeout, exit, replacement, same installer PID, request counts, correct image or refusal. ${rejected} altered transcripts rejected. This checks the saved text only.`);
}
module.exports = { check };
