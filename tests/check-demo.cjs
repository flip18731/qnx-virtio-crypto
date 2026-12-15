#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a transcript of the whole scripted demo with its follow-up tests
 * (scripts/regress.sh: scenes 1-9 and 11, the adversarial tests, a fuzzer pass)
 * from the x86_64 PCI target. Node.js 20+, no packages. This checks the saved text only.
 *   node tests/check-demo.cjs [evidence/demo-run-msix.log]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const devcrypto = require('./check-devcrypto.cjs');

const clean = t => t.replace(/\r/g, '').replace(/\x1b\[[0-9;]*m/g, '');
const STATUS = /^completions +: (\d+) at once, (\d+) woken by interrupt, (\d+) by the lost-interrupt watchdog, 0 by spin \(-s\)$/;
const MSIX = /^pci +: B\d+:D\d+:F\d+ \(1af4:1054\) irq \d+ \(MSI-X, 2 vectors, interrupt service thread\)$/;

function scenes(text) {
  const out = {};
  let cur = null;
  for (const l of text.split('\n')) {
    const m = l.match(/^=== (?:(\d+)\. |(After the demo))/);
    if (m) { const k = m[1] || 'after'; if (out[k]) throw Error(`scene ${k} appears twice`); cur = out[k] = { k, banner: l, lines: [] }; continue; }
    if (cur) cur.lines.push(l);
  }
  return out;
}

function check(raw) {
  const text = clean(raw);
  if (/\[FAIL\]|No space left|: not found|Permission denied|inconsistent lengths/.test(text)) throw Error('a failure is in the transcript');
  const S = scenes(text);
  for (const k of ['1', '2', '3', '4', '5', '6', '7', '8', '9', '11', 'after']) if (!S[k]) throw Error('missing scene ' + k);
  if (Object.keys(S).length !== 11) throw Error('unexpected extra scene');
  const one = (k, re, what) => { const h = S[k].lines.filter(l => re.test(l)); if (h.length !== 1) throw Error(`scene ${k}: expected exactly one line: ${what} (found ${h.length})`); return h[0].match(re); };
  const count = (k, re) => S[k].lines.filter(l => re.test(l)).length;
  const at = (k, re) => S[k].lines.findIndex(l => re.test(l));
  const r = {};

  // 1: the device, the unprivileged driver, MSI-X
  one('1', /^QNX \S+ 8\.0\.0 .* x86_64$/, 'QNX 8.0 x86_64 banner');
  one('1', /^\s+vid\/did: 1af4\/1054$/, 'the virtio-crypto PCI device');
  one('1', /^crw-rw---- +1 100 100 .* \/dev\/vcrypto$/, '/dev/vcrypto owned by uid 100');
  one('1', /^ *\d+ \.\/devc-vcrypto +100 *$/, 'the driver running as uid 100');
  one('1', MSIX, 'status line with MSI-X');
  one('1', /^device status +: ready$/, 'device ready');
  one('1', /^errors +: 0$/, 'no device errors');
  if (one('1', STATUS, 'completion counters')[3] !== '0') throw Error('scene 1: a completion was found by the watchdog');

  // 2: known answers and the cross-check
  one('2', /^KAT: 0 failed$/, 'known-answer result');
  if (count('2', /^\[PASS\] F\.2\.[15] CBC-AES(128|256) {2}encrypt ok, decrypt ok$/) !== 2) throw Error('scene 2: the two CBC known answers are not both passed');
  if (count('2', /^\[PASS\] aes-(128|192|256)-cbc {2}25\/25 random requests: device == OpenSSL, decrypt\(encrypt\(x\)\) == x$/) !== 3) throw Error('scene 2: expected three key sizes against OpenSSL');
  one('2', /^cross-check: 0\/75 requests failed$/, 'cross-check total');

  // 3: qcrypto, routed by tags
  one('3', /^tag "hw" -> plugin vcrypto, tag "sw" -> plugin openssl-3$/, 'routing of the two tags');
  if (count('3', /^\[PASS\] aes-(128|192|256)-cbc (padding=(none|pkcs7|iso7816)|in place, chunk=\d+) +hw\(encrypt\) == sw\(encrypt\), hw\(decrypt(\(sw\))?\) == plaintext$/) !== 12) throw Error('scene 3: expected 12 passed qcrypto checks');

  // 4: two crashes under load
  one('4', /^200 round trips, 0 failed$/, 'client result');
  const order4 = [/^>>> slay -s SEGV devc-vcrypto$/, /^>>> slay -s KILL devc-vcrypto$/, /^200 round trips, 0 failed$/, /exited \(status 139\), restart #1$/, /exited \(status 137\), restart #2$/].map(re => at('4', re));
  if (order4.some(i => i < 0) || order4.some((v, i) => i && v <= order4[i - 1])) throw Error('scene 4: the two kills and the two restarts are not in order');
  // a killed driver leaves the client's device session behind, unless the kill fell between two of them
  const rec4 = count('4', /^devc-vcrypto: reclaimed \d+ stale device session\(s\) of a previous instance$/);
  if (rec4 < 1 || rec4 > 2) throw Error('scene 4: a new driver must reclaim the sessions its predecessor left on the device');

  // 5: interrupts and priority inheritance
  one('5', MSIX, 'status line with MSI-X');
  one('5', /^errors +: 0$/, 'no device errors');
  const c5 = one('5', STATUS, 'completion counters');
  if (c5[3] !== '0' || +c5[2] === 0) throw Error('scene 5: completions are not interrupt-driven');
  for (const p of [30, 7]) one('5', new RegExp(`^\\[PASS\\] P[12] client at priority ${p}: measured driver thread priority ${p}: requests ok=y, sent at ${p}, driver thread ran at ${p}$`), `priority ${p} inherited`);
  one('5', /^summary: 2 pass, 0 fail$/, 'priority summary');

  // 6: hostile clients
  const sums = S['6'].lines.filter(l => /^summary: /.test(l)).map(l => l.replace(/, seed \d+\)$/, ')'));
  const want6 = ['54', '17', '9', '3', '1'].map(n => `summary: ${n} pass, 0 fail`).concat('summary: 5 pass, 0 fail (100000 messages in total)');
  if (sums.join('|') !== want6.join('|')) throw Error('scene 6: the six summaries are not as expected: ' + sums.join(' | '));
  const f3 = one('6', /^\[PASS\] F3 driver never restarted: pid before (\d+), after (\d+)$/, 'driver pid across the fuzzer');
  if (f3[1] !== f3[2]) throw Error('scene 6: the driver restarted during the fuzzer');
  one('6', /^\[PASS\] F2 every oracle request during fuzzing == OpenSSL: 0 processes saw a wrong result$/, 'results during fuzzing');
  one('6', /^sessions open +: 0$/, 'no session left');
  one('6', /^errors +: 0$/, 'no device errors');

  // 7: the update
  const sealed = one('7', /^sealed update\.img -> update\.sealed: (\d+) bytes, AES-256-CBC \+ HMAC-SHA256 \(tag sw\)$/, 'sealed image');
  const inst = one('7', /^installed installed\.img: (\d+) bytes$/, 'installed image');
  if (sealed[1] !== inst[1]) throw Error('scene 7: installed size differs from the sealed size');
  const i7 = [/^decrypting on vcrypto \(tag hw\)$/, /^>>> slay -s SEGV devc-vcrypto$/, /^>>> slay -s KILL devc-vcrypto$/, /^installed installed\.img: /].map(re => at('7', re));
  if (i7.some(i => i < 0) || i7.some((v, i) => i && v <= i7[i - 1])) throw Error('scene 7: the two kills are not inside the installation');
  one('7', /exited \(status 139\), restart #3$/, 'restart after SIGSEGV');
  one('7', /exited \(status 137\), restart #4$/, 'restart after SIGKILL');
  const sha = S['7'].lines.map(l => l.match(/^([0-9a-f]{64}) {2}(update|installed)\.img$/)).filter(Boolean);
  if (sha.length !== 2 || sha[0][2] !== 'update' || sha[1][2] !== 'installed' || sha[0][1] !== sha[1][1]) throw Error('scene 7: the installed image does not have the SHA-256 of the source');
  const t7 = [/^>>> flip one byte of the sealed image$/, /^REJECTED: authentication failed, the image was modified\. Nothing was written\.$/, /^ls: tampered\.img\*: No such file or directory$/,
              /^>>> valid image, but one byte is changed after the HMAC check, while it is being decrypted$/, /^>>> byte at \d+ MB changed$/,
              /^REJECTED: the file changed after it was authenticated\. swapped\.img\.part removed, nothing installed\.$/, /^ls: swapped\.img\*: No such file or directory$/].map(re => at('7', re));
  if (t7.some(i => i < 0) || t7.some((v, i) => i && v <= t7[i - 1])) throw Error('scene 7: the two tampered images were not both rejected with nothing written');
  r.imageBytes = +inst[1]; r.sha256 = sha[0][1];

  // 8: SLM
  one('8', /^ +<SLM:repair backoff="1">restart<\/SLM:repair>$/, 'SLM restart rule');
  const pid8 = one('8', /^ *(\d+) tmp\/vc\/devc-vcrypto +100 *$/, 'the driver started by SLM as uid 100')[1];
  one('8', /^150 round trips, 0 failed$/, 'client result');
  const k1 = one('8', /^slm: Component 'devc-vcrypto' \(pid (\d+)\) terminated by uncaught signal 11$/, 'SLM saw the SIGSEGV')[1];
  const k2 = one('8', /^slm: Component 'devc-vcrypto' \(pid (\d+)\) terminated by uncaught signal 9$/, 'SLM saw the SIGKILL')[1];
  if (k1 !== pid8 || k2 === k1) throw Error('scene 8: the pids of the killed drivers do not fit');
  if (!(at('8', /^>>> slmctl stop devc-vcrypto/) >= 0 && at('8', /^ls: \/dev\/vcrypto: No such file or directory$/) > at('8', /^>>> slmctl stop devc-vcrypto/))) throw Error('scene 8: the driver was not stopped in order');

  // 9: the guard, with its control
  const ctl = at('9', /^--- without containment/), con = at('9', /^--- with containment$/), who = at('9', /^--- the guard runs as uid 101, not root$/);
  if (!(ctl >= 0 && con > ctl && who > con)) throw Error('scene 9: control and containment parts are missing');
  const kat = S['9'].lines.map((l, i) => [i, l.match(/^KAT: (\d+) failed$/)]).filter(x => x[1]);
  if (kat.length !== 2 || !(kat[0][0] > ctl && kat[0][0] < con) || +kat[0][1][1] === 0) throw Error('scene 9: without the guard the new client must fail (the control)');
  if (!(kat[1][0] > con && kat[1][0] < who) || kat[1][1][1] !== '0') throw Error('scene 9: with the guard the new client must pass');
  const hoard = S['9'].lines.map(l => l.match(/^vcabuse hoard: pid (\d+) holds \d+ session\(s\), then refused$/)).filter(Boolean).map(m => m[1]);
  const held = S['9'].lines.map(l => l.match(/^vcguard: pid (\d+) \(ab-hoard\) contained, level 1: 1 session, 50 requests\/s \(enforced by the driver, other clients unaffected\)$/)).filter(Boolean).map(m => m[1]);
  if (hoard.length !== 4 || held.length !== 4 || hoard.slice().sort().join() !== held.slice().sort().join()) throw Error('scene 9: the four contained processes are not the four hoarders');
  one('9', /^clients +: \d+ tracked, 4 limited by a monitor, /, 'driver status: four clients limited');
  one('9', /^ *\d+ \.\/vcguard +101 *$/, 'the guard running as uid 101');
  one('9', /^300 round trips, 0 failed$/, 'the normal client');
  if (count('9', /^\[PASS\] (canaries|selftest): /) !== 2) throw Error('scene 9: the model checks did not both pass');

  // 11: /dev/crypto
  r.devcrypto = devcrypto.check(S['11'].banner + '\n' + S['11'].lines.join('\n'));

  // afterwards, on the same build
  const A = S.after.lines, tests = [], wantA = { watch: 5, malformed: 54, session: 17, io: 9, 'conc 6 150': 3, 'kill 10': 1, 'storm 1000': 1, prio: 2 };
  for (let i = 0; i < A.length; i++) {
    const m = A[i].match(/^--- vcadv (.+)$/);
    if (!m) continue;
    const s = A.slice(i + 1, i + 3).map(l => l.match(/^summary: (\d+) pass, (\d+) fail$/)).find(Boolean);
    if (!s || s[2] !== '0' || +s[1] !== wantA[m[1]]) throw Error(`after the demo: vcadv ${m[1]} did not pass its ${wantA[m[1]]} checks`);
    tests.push(m[1]);
  }
  if (tests.join('|') !== Object.keys(wantA).join('|')) throw Error('after the demo: not all eight adversarial tests ran');
  const fz = one('after', /^summary: 5 pass, 0 fail \((\d+) messages in total, seed (\d+)\)$/, 'fuzzer summary');
  if (+fz[1] < 200000) throw Error('after the demo: fewer than 200,000 fuzzed messages');
  const end = at('after', /^--- the driver afterwards$/);
  if (end < 0 || end < at('after', /^--- vcfuzz /)) throw Error('after the demo: the final status is missing');
  one('after', MSIX, 'final status line with MSI-X');
  one('after', /^device status +: ready$/, 'device ready at the end');
  one('after', /^sessions open +: 0$/, 'no session left at the end');
  one('after', /^errors +: 0$/, 'no device errors at the end');
  const req = +one('after', /^requests +: (\d+)$/, 'request total')[1], cf = one('after', STATUS, 'final completion counters');
  if (cf[3] !== '0' || +cf[1] + +cf[2] < req || req === 0) throw Error('after the demo: the completion counters do not fit');
  one('after', /^regress: finished$/, 'the last line of the run');
  Object.assign(r, { fuzzMessages: +fz[1] + 100000, fuzzSeed: +fz[2], adversarialChecks: Object.values(wantA).reduce((a, b) => a + b, 0),
                     requestsAtEnd: req, byInterruptAtEnd: +cf[2], atOnceAtEnd: +cf[1], byWatchdogAtEnd: +cf[3] });
  return r;
}

if (require.main === module) {
  const file = process.argv[2] || path.join(__dirname, '..', 'evidence', 'demo-run-msix.log');
  const raw = fs.readFileSync(file, 'utf8');
  const r = check(raw);
  console.log(r);
  let rejected = 0, total = 0;
  const inScene = (n, f) => t => { const a = t.search(new RegExp(`=== ${n}\\. `)); if (a < 0) return t; const rest = t.slice(a + 5), b = rest.search(/=== (\d+\. |After)/); const end = b < 0 ? t.length : a + 5 + b; return t.slice(0, a) + f(t.slice(a, end)) + t.slice(end); };
  const muts = [
    t => t.replace(/^([0-9a-f]{63})[0-9a-f]( {2}installed\.img)$/m, (m, a, b) => a + (m[63] === '0' ? '1' : '0') + b),
    t => t.replace(/^REJECTED: the file changed after it was authenticated[^\n]*\n/m, ''),
    t => t.replace(/^REJECTED: the file changed after it was authenticated[^\n]*$/m, 'vcota: update.sealed: No space left on device'),
    inScene(2, s => s.replace(/KAT: 0 failed/, 'KAT: 1 failed')),
    inScene(3, s => s.replace(/^\[PASS\] aes-192-cbc padding=pkcs7[^\n]*\n/m, '')),
    inScene(4, s => s.replace(/200 round trips, 0 failed/, '200 round trips, 3 failed')),
    inScene(4, s => s.replace(/^[^\n]*restart #2\n/m, '')),
    inScene(1, s => s.replace(/irq \d+ \(MSI-X, 2 vectors, interrupt service thread\)/, 'irq 10 (interrupt service thread)')),
    inScene(5, s => s.replace(/sent at 30, driver thread ran at 30/, 'sent at 30, driver thread ran at 10')),
    inScene(6, s => s.replace(/summary: 54 pass, 0 fail/, 'summary: 53 pass, 1 fail')),
    inScene(6, s => s.replace(/(F3 driver never restarted: pid before \d+, after )\d+/, '$11234')),
    inScene(7, s => s.replace(/^>>> slay -s KILL devc-vcrypto\n/m, '')),
    inScene(8, s => s.replace(/^slm: Component[^\n]*signal 11\n/m, '')),
    inScene(9, s => s.replace(/KAT: [1-9]\d* failed/, 'KAT: 0 failed')),
    inScene(9, s => s.replace(/(vcguard: pid )\d+( \(ab-hoard\) contained)/, '$11$2')),
    inScene(9, s => s.replace(/300 round trips, 0 failed/, '300 round trips, 12 failed')),
    inScene(11, s => s.replace(/device requests: 769;/, 'device requests: 700;')),
    t => t.replace(/(--- vcadv malformed\n[^\n]*\n)summary: 54 pass, 0 fail/, '$1summary: 50 pass, 4 fail'),
    t => t.replace(/\(240000 messages in total/, '(24000 messages in total'),
    t => t.replace(/(--- the driver afterwards[\s\S]*?errors +: )0/, '$12'),
    t => t.replace(/(--- the driver afterwards[\s\S]*?), 0 by the lost-interrupt watchdog/, '$1, 3 by the lost-interrupt watchdog'),
    t => t.replace(/\n?regress: finished\s*$/, '\n'),
    t => t.replace(/=== 8\. [\s\S]*?(?==== 9\. )/, ''),
  ];
  for (const mut of muts) { const t = mut(clean(raw)); if (t === clean(raw)) continue; total++; try { check(t); } catch { rejected++; } }
  if (rejected !== total || total < 20) { console.error(`FAIL only ${rejected} of ${total} altered transcripts rejected`); process.exit(1); }
  console.log(`PASS scripted demo, scenes 1-9 and 11, with MSI-X: known answers and cross-checks correct, 0 failed round trips across the driver kills of scenes 4, 7, 8 and 11, the installed image has the source's SHA-256 and both tampered images were rejected, the guard's control failed and its containment passed, ${r.adversarialChecks} adversarial checks and ${r.fuzzMessages - 100000} fuzzed messages afterwards (100000 more in scene 6), ${r.requestsAtEnd} requests with 0 errors and 0 completions found by the watchdog. ${rejected} altered transcripts rejected. This checks the saved text only.`);
}
module.exports = { check };
