#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a transcript of the /dev/crypto scene (scripts/demo.sh 11, docs/DEVCRYPTO.md).
 * Node.js 20+, no packages. This checks the saved text only.
 *   node tests/check-devcrypto.cjs [evidence/devcrypto-run.log]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const clean = t => t.replace(/\r/g, '').replace(/\x1b\[[0-9;]*m/g, '');

function check(raw) {
  const text = clean(raw), lines = text.split('\n');
  if (!/^=== 11\. The third door: QNX \/dev\/crypto \(cryptodev\) and stock OpenSSL on the same device ===$/m.test(text)) throw Error('missing the scene banner');
  if (/\bFAIL\b|No space left|: not found|cannot /.test(text)) throw Error('a failure is in the transcript');
  const one = (re, what) => { const h = lines.filter(l => re.test(l)); if (h.length !== 1) throw Error(`expected exactly one line: ${what} (found ${h.length})`); return h[0].match(re); };
  // every test line ends in "ok" or in a stated reason for skipping it
  const all = text.indexOf('\nvcdevcr all:'), head = text.slice(0, all < 0 ? 0 : all).split('\n');
  const ok = head.filter(l => /^ {2}\S.* ok$/.test(l)), skipped = head.filter(l => /^ {2}\S.* skipped: not offered by this device$/.test(l));
  const res = one(/^vcdevcr all: (\d+) checks, (\d+) failed: PASS$/, 'summary of the test program');
  if (+res[1] !== ok.length || res[2] !== '0') throw Error(`the summary says ${res[1]} checks, the transcript has ${ok.length}`);
  for (const [re, what] of [
    [/^ {2}AES-128-CBC {2}SP 800-38A F\.2\.1\/F\.2\.2 +ok$/, 'AES-128-CBC known answer'],
    [/^ {2}AES-192-CBC {2}SP 800-38A F\.2\.3\/F\.2\.4 +ok$/, 'AES-192-CBC known answer'],
    [/^ {2}AES-256-CBC {2}SP 800-38A F\.2\.5\/F\.2\.6 +ok$/, 'AES-256-CBC known answer'],
    [/^ {2}SHA-256 +FIPS 180-4 "abc" \(stock plugin\) +ok$/, 'SHA-256 through the stock plugin'],
    [/^ {2}HMAC-SHA-256 RFC 4231 case 2 \(stock plugin\) +ok$/, 'HMAC-SHA-256 through the stock plugin'],
    [/^ {2}those two stayed in software \(driver counter did not move\) +ok$/, 'proof that digests stay in software'],
    [/^ {2}AES-CBC {2}200 x encrypt == OpenSSL, decrypt == input \(some > 64 KiB\) ok$/, 'AES-CBC against OpenSSL'],
    [/^ {2}AES-CMAC 200 x tag == OpenSSL CMAC \(0 B \.\. 80 KiB\) +ok$/, 'AES-CMAC against OpenSSL'],
    [/^ {2}100 sessions opened \(the driver gives one process 64\) +ok$/, '100 sessions over 64 driver sessions'],
    [/^ {2}each used 3 times in turn, every result == OpenSSL +ok$/, 'every pooled session used again'],
    [/^ {2}200 round trips, every result == OpenSSL +ok$/, 'four threads'],
  ]) one(re, what);
  if (lines.filter(l => /^ {2}AES-CMAC {5}RFC 4493, \d+-byte message +ok$/.test(l)).length !== 4) throw Error('expected the four RFC 4493 CMAC vectors');
  const dev = one(/^ {2}the device did the AES: driver counted \+(\d+), expected (\d+) +ok$/, 'driver counter for the known answers');
  if (dev[1] !== dev[2] || +dev[1] === 0) throw Error('the driver counter does not show the device doing the AES');
  const rnd = +one(/^ {2}device requests for these: \+(\d+)$/, 'driver counter for the random requests')[1];
  if (rnd < 400) throw Error(`only ${rnd} device requests for 400 random operations`);
  for (const l of skipped) if (!/^ {2}AES-(128-ECB|256-ECB|ECB|XTS)\b/.test(l)) throw Error('an unexpected test was skipped: ' + l.trim());
  // the crash in the middle of a client
  const loop = one(/^ {2}(\d+) of (\d+) round trips correct +ok$/, 'client across a driver crash');
  if (loop[1] !== loop[2] || +loop[1] < 100) throw Error('the /dev/crypto client lost round trips');
  one(/^vcdevcr loop: 1 checks, 0 failed: PASS$/, 'summary of the crash test');
  if (!(text.indexOf('a driver crash in the middle') > all && all > 0)) throw Error('the crash test is not after the test program');
  // stock OpenSSL
  one(/^Engine "devcrypto" set\.$/, 'OpenSSL using the devcrypto engine');
  const ossl = +one(/^device requests: (\d+); output identical to OpenSSL in software$/, 'OpenSSL result')[1];
  if (ossl !== 769) throw Error(`OpenSSL caused ${ossl} device requests; 3 MiB in 4 KiB pieces and one padding block are 769`);
  const uid = one(/^ *\d+ devcrypto +(\d+) *$/, 'the devcrypto process');
  return { checks: ok.length, skipped: skipped.map(l => l.trim().split(/\s{2,}/)[0]), knownAnswerRequests: +dev[1], randomRequests: rnd,
           roundTripsAcrossCrash: +loop[1], opensslRequests: ossl, devcryptoUid: +uid[1] };
}

if (require.main === module) {
  const file = process.argv[2] || path.join(__dirname, '..', 'evidence', 'devcrypto-run.log');
  const raw = fs.readFileSync(file, 'utf8');
  const r = check(raw);
  console.log(r);
  let rejected = 0, total = 0;
  const muts = [
    t => t.replace(/vcdevcr all: 16 checks, 0 failed: PASS/, 'vcdevcr all: 16 checks, 1 failed: FAIL'),
    t => t.replace(/^ {2}AES-192-CBC[^\n]*\n/m, ''),
    t => t.replace(/driver counted \+16, expected 16/, 'driver counted +0, expected 16'),
    t => t.replace(/^ {2}those two stayed in software[^\n]*\n/m, ''),
    t => t.replace(/150 of 150 round trips correct/, '149 of 150 round trips correct'),
    t => t.replace(/device requests: 769; output identical/, 'device requests: 0; output identical'),
    t => t.replace(/^Engine "devcrypto" set\.\n/m, ''),
    t => t.replace(/(AES-CMAC {5}RFC 4493, 40-byte message +)ok/, '$1skipped: not offered by this device'),
    t => t.replace(/device requests for these: \+\d+/, 'device requests for these: +12'),
    t => t.replace(/^ {2}100 sessions opened[^\n]*\n/m, ''),
    t => t.replace(/vcdevcr all: 16 checks/, 'vcdevcr all: 18 checks'),
    t => t.replace(/^vcdevcr loop: 1 checks, 0 failed: PASS\n/m, ''),
    t => t.replace(/output identical to OpenSSL in software/, 'output DIFFERS from OpenSSL in software'),
  ];
  for (const mut of muts) { const t = mut(raw); if (t === raw) continue; total++; try { check(t); } catch { rejected++; } }
  if (rejected !== total || total < 11) { console.error(`FAIL only ${rejected} of ${total} altered transcripts rejected`); process.exit(1); }
  console.log(`PASS /dev/crypto: ${r.checks} checks (skipped because the device does not offer them: ${r.skipped.join(', ') || 'none'}), the driver counted the AES requests, ${r.roundTripsAcrossCrash} round trips correct across a driver crash, stock OpenSSL made ${r.opensslRequests} device requests with output identical to software. ${rejected} altered transcripts rejected. This checks the saved text only.`);
}
module.exports = { check };
