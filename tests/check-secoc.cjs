#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a transcript of scripts/secoc-series.sh, the SecOC measurement series
 * (docs/SECOC.md). Node.js 20+, no packages. This checks the saved text only:
 * every count in it must add up, across the sender, the attacker, the receiver
 * and the score, and a list of altered copies of the transcript must fail.
 *   node tests/check-secoc.cjs [evidence/secoc-series.log]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const PERIODS = [20000, 10000, 5000, 2000, 1000, 500];
const KINDS = ['forge', 'wrongkey', 'bitflip', 'replay', 'malformed', 'unknown id'];
// the campaign's fixed rotation of ten: bitflip x4, replay x2, the others x1
const SHARE = { forge: 1, wrongkey: 1, bitflip: 4, replay: 2, malformed: 1, 'unknown id': 1 };
const LOADS = ['priority 10, -q 1', 'priority 30, -q 1', 'priority 30, -q 4'];

function sections(text) {
  const out = [];
  let cur = null;
  for (const l of text.split('\n')) {
    const m = l.match(/^=== (.+) ===$/);
    if (m) { cur = { name: m[1], lines: [] }; out.push(cur); continue; }
    if (cur) cur.lines.push(l);
  }
  return out;
}
function one(s, re, what) {
  const hits = s.lines.filter(l => re.test(l));
  if (hits.length !== 1) throw Error(`${s.name}: expected exactly one ${what}, found ${hits.length}`);
  return hits[0].match(re).slice(1).map(x => (x !== undefined && /^-?[\d.]+$/.test(x) ? +x : x));
}
function count(s, re) { return s.lines.filter(l => re.test(l)).length; }
function eq(s, a, b, what) { if (a !== b) throw Error(`${s.name}: ${what}: ${a} != ${b}`); }

const LAT = /^(?:MAC time \(send\)|verify time +): n=(\d+)  min (\d+)  median (\d+)  p99 (\d+)  p99\.9 (\d+)  max (\d+) us$/;

/* one experiment: sender, attacker, receiver and score must agree with each other and the plan */
function experiment(s) {
  const [n, period, attacks, attackMs, prio, load, faults] =
    one(s, /^plan: (\d+) frames, one every (\d+) us; (\d+) attack frames, one every (\d+) ms; receiver at priority (\d+); load (\d+) s; faults ([01])$/, 'plan');
  const r = { n, period, attacks, prio, load, faults };
  one(s, new RegExp(`^sender ECU: MAC on vcrypto \\(tag hw\\), to 10\\.77\\.0\\.2:5600, ${n} frames, one every ${period} us$`), 'sender start');
  const [rn, secs, rate, sched, late] = one(s, /^send rate +: (\d+) frames in ([\d.]+) s = (\d+) frames\/s \(schedule (\d+) frames\/s\), (\d+) late$/, 'send rate');
  eq(s, rn, n, 'frames scheduled');
  eq(s, sched, Math.round(1e6 / period), 'schedule');
  const [txSent, txNot] = one(s, /^sender: (\d+) frames sent, (\d+) not sent$/, 'sender summary');
  eq(s, txSent + txNot, n, 'sent + not sent');
  eq(s, count(s, /^TX .* not sent: crypto device unavailable/), txNot, 'frames not sent, one line each');
  const mac = s.lines.filter(l => /^MAC time \(send\): /.test(l));
  if (mac.length !== 1) throw Error(`${s.name}: one MAC time line expected`);
  const [macN, , macMed, macP99] = mac[0].match(LAT).slice(1).map(Number);
  eq(s, macN, txSent, 'MAC samples');
  Object.assign(r, { rate, secs, late, txSent, txNot, macMed, macP99 });

  one(s, /^receiver ECU: verifying on vcrypto \(tag hw\), udp port 5600, receive buffer (\d+) bytes$/, 'receiver start');
  const [got] = one(s, /^frames received : (\d+)$/, 'frames received');
  const [acc, rej, bad, rep, mal, unk, drop] =
    one(s, /^accepted (\d+), rejected (\d+) \(bad MAC (\d+), replay (\d+), malformed (\d+), unknown id (\d+)\), dropped (\d+)$/, 'receiver verdicts');
  eq(s, rej, bad + rep + mal + unk, 'rejected = sum of reasons');
  eq(s, acc + rej + drop, got, 'receiver verdicts = frames received');
  const vt = s.lines.filter(l => /^verify time +: /.test(l));
  if (vt.length !== 1) throw Error(`${s.name}: one verify time line expected`);
  const [vtN, , vtMed, vtP99, vtP999, vtMax] = vt[0].match(LAT).slice(1).map(Number);
  // every frame with a known data id is verified once; drops are timed apart
  eq(s, vtN, got - drop - mal - unk, 'verify samples');
  const [slow] = one(s, /^verify > 100 ms: (\d+) frame\(s\)$/, 'slow verifications');
  eq(s, count(s, /^RX .* after \d+ ms \(the driver was restarting\)$/), slow, 'slow verifications, one line each');
  eq(s, count(s, /^RX .* DROP   crypto device unavailable for [\d.]+ s, not accepted$/), drop, 'drops, one line each');
  Object.assign(r, { got, acc, drop, vtMed, vtP99, vtP999, vtMax, slow });

  one(s, /^---- score \(receiver's verdicts vs\. the sender's own record\) ----$/, 'score');
  const [sSent, gen] = one(s, /^frames sent by ECU A +: (\d+), received: (\d+)$/, 'score: frames sent');
  eq(s, sSent, txSent, 'the score has the sender\'s record');
  const [gok, gtot] = one(s, /^genuine frames accepted +: (\d+) \/ (\d+)$/, 'genuine accepted');
  eq(s, gtot, gen, 'genuine received');
  const gdropL = s.lines.filter(l => /^genuine frames dropped/.test(l));
  const gdrop = gdropL.length ? +gdropL[0].match(/^genuine frames dropped +: (\d+) +\(device unavailable: fail closed\)$/)[1] : 0;
  const [arej, atot] = one(s, /^attack frames rejected +: (\d+) \/ (\d+)(?: +\(\+ dropped, fail closed\))?$/, 'attacks rejected');
  const adropL = s.lines.filter(l => /^attack frames dropped/.test(l));
  const adrop = adropL.length ? +adropL[0].match(/^attack frames dropped +: (\d+)$/)[1] : 0;
  const [lost] = one(s, /^genuine frames lost on the bus: (\d+)(?:  \(of these, replayed by the attacker later: see replay\))?$/, 'lost on the bus');
  eq(s, lost, sSent - gen, 'lost on the bus');
  // a genuine frame lost on the bus whose copy the attacker replayed later: the replay arrived first
  const rl = s.lines.filter(l => /^replays of a lost frame/.test(l));
  const lostReplayed = rl.length ? +rl[0].match(/^replays of a lost frame +: (\d+) +\(first arrival was the attacker's copy\)$/)[1] : 0;
  if (lostReplayed > lost) throw Error(`${s.name}: more replayed lost frames than lost frames`);
  if (/\(of these, replayed by the attacker later: see replay\)$/.test(s.lines.find(l => /^genuine frames lost on the bus/.test(l))) !== (lostReplayed > 0))
    throw Error(`${s.name}: the lost-frame note and the replay count disagree`);
  const [aSent, aGot] = one(s, /^attack frames sent +: (\d+) \(the attacker's own record\), received: (\d+)$/, 'attack frames sent');
  eq(s, aSent, attacks, 'attack frames in the attacker\'s record');
  eq(s, aGot, atot, 'attack frames received');
  const [wrong] = one(s, /^wrong verdicts +: (\d+)$/, 'wrong verdicts');
  eq(s, wrong, 0, 'wrong verdicts');
  // the receiver's own counts and the score must describe the same frames
  eq(s, gok + gdrop, gen, 'every genuine frame accepted or dropped');
  eq(s, arej + adrop, atot, 'every attack frame rejected or dropped');
  eq(s, gen + atot, got, 'genuine + attack = received');
  eq(s, acc, gok, 'accepted = genuine accepted');
  eq(s, rej, arej, 'rejected = attacks rejected');
  eq(s, drop, gdrop + adrop, 'drops');

  let kr = 0, kd = 0, krej = 0;
  const kinds = {};
  for (const k of KINDS) {
    const [ks, kg, kj, kb, kp, km, ku, kdr, ka] = one(s, new RegExp(`^  ${k.padEnd(11)}: +(\\d+) sent, +(\\d+) received: +(\\d+) rejected \\(bad MAC (\\d+), replay (\\d+), malformed (\\d+), unknown id (\\d+)\\), (\\d+) dropped, (\\d+) accepted$`), `${k} line`);
    eq(s, kj, kb + kp + km + ku, `${k}: rejected = sum of reasons`);
    eq(s, kj + kdr + ka, kg, `${k}: verdicts = received`);
    eq(s, ka, 0, `${k}: accepted`);
    if (kg > ks) throw Error(`${s.name}: ${k}: more received than sent`);
    eq(s, ks, attacks / 10 * SHARE[k], `${k}: share of the rotation`);
    kr += kg; kd += kdr; krej += kj;
    kinds[k] = { sent: ks, got: kg, rej: kj, badMac: kb, replay: kp, malformed: km, unknown: ku, drop: kdr };
  }
  if (count(s, /^  unlisted /)) throw Error(`${s.name}: attack frames that are not in the attacker's record`);
  eq(s, kr, atot, 'per kind received = attacks received');
  eq(s, kd, adrop, 'per kind dropped = attacks dropped');
  eq(s, krej, arej, 'per kind rejected = attacks rejected');
  const [bs, bt, br, bt2] = one(s, /^bit positions flipped +: (\d+) \/ (\d+) sent, (\d+) \/ (\d+) received and rejected$/, 'bit positions');
  eq(s, bt, 192, 'bits in a frame'); eq(s, bt2, 192, 'bits in a frame');
  if (attacks) {
    const [f, w, b, bp, p, m, u] = one(s, /^attacker: sent forge (\d+), wrongkey (\d+), bitflip (\d+) \((\d+) bit positions\), replay (\d+), malformed (\d+), unknown id (\d+)$/, 'attacker summary');
    eq(s, [f, w, b, p, m, u].join(), KINDS.map(k => kinds[k].sent).join(), 'the attacker and the score');
    eq(s, bp, Math.min(192, b), 'bit positions the attacker used');
    eq(s, bs, Math.min(192, b), 'bit positions in the record');
  } else {
    if (count(s, /^attacker: /)) throw Error(`${s.name}: an attacker that was not planned`);
    eq(s, bs + br, 0, 'bit positions without attacks');
  }
  if (lostReplayed > kinds.replay.rej) throw Error(`${s.name}: replayed lost frames not among the rejected replays`);
  Object.assign(r, { gen, gok, gdrop, lost, lostReplayed, atot, arej, adrop, kinds, bitsRejected: br, wrong });
  return r;
}

function check(raw) {
  const text = raw.replace(/\r/g, '').replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '');
  if ((text.match(/^QNX \S+ 8\.0\.0 .* x86_64$/gm) || []).length !== 2) throw Error('expected the QNX 8.0 x86_64 banner of both ECUs');
  if (!/^QEMU emulator version 11\.1\.0\b/m.test(text)) throw Error('missing the QEMU 11.1.0 version line');
  if (/\bFAIL\b/.test(text)) throw Error('a failed step is in the transcript');
  if (!/^secoc series: finished$/m.test(text)) throw Error('the series did not finish');
  if (!/^the same key on both ECUs \(checksums compared, key not shown\)$/m.test(text)) throw Error('key check missing');
  if (!/^the attacker runs as uid 200 and cannot read ecu\.key$/m.test(text)) throw Error('attacker permission check missing');
  if ((text.match(/^pci +: .* \(MSI-X, 2 vectors, interrupt service thread\)$/gm) || []).length < 4) throw Error('the drivers do not report MSI-X');
  const S = sections(text);
  const names = S.map(s => s.name);
  const want = ['secoc series: setup', "secoc: 1. the device's CMAC on both ECUs",
    ...PERIODS.map(p => `secoc: 2. period ${p} us`), 'secoc: 3. attack campaign', 'secoc: 4. faults with traffic and attacks',
    ...LOADS.map(l => `secoc: 5. load, receiver at ${l}`), 'secoc series: the drivers afterwards'];
  if (names.join('|') !== want.join('|')) throw Error(`the parts are not the planned ones: ${names.join(' | ')}`);
  const sec = n => S.find(s => s.name === n);
  const r = {};

  // 1. the device's CMAC, on each ECU: RFC 4493 subkey and four examples, 10 000 random messages vs OpenSSL
  const c = sec("secoc: 1. the device's CMAC on both ECUs");
  if (c.lines.filter(l => /^  RFC 4493 .* ok$/.test(l)).length !== 10) throw Error('RFC 4493: 10 results expected, all ok');
  if (c.lines.filter(l => /^  random keys, 0\.\.64-byte messages: 10000\/10000 device CMAC == OpenSSL CMAC \(0 errors\)$/.test(l)).length !== 2) throw Error('random CMACs');
  if (c.lines.filter(l => /^selftest PASS$/.test(l)).length !== 2) throw Error('selftest on both ECUs');
  if (c.lines.filter(l => /^AES-CMAC composed from AES-CBC on vcrypto \(tag hw\)$/.test(l)).length !== 2) throw Error('CMAC not on the device');

  // 2. the send period: every frame received and accepted, none lost, no attack, no fault
  r.sweep = PERIODS.map(p => {
    const e = experiment(sec(`secoc: 2. period ${p} us`));
    if (e.n !== 2000 || e.attacks || e.load || e.faults) throw Error(`period ${p}: not the planned run`);
    if (e.gok !== 2000 || e.lost || e.drop || e.txNot) throw Error(`period ${p}: ${e.gok} of 2000 accepted, ${e.lost} lost`);
    return e;
  });

  // 3. the campaign: 2000 attack frames, all received and rejected, every bit position, every genuine frame accepted
  const k = experiment(sec('secoc: 3. attack campaign'));
  if (k.n !== 4000 || k.attacks !== 2000) throw Error('campaign: not the planned size');
  if (k.atot !== 2000 || k.arej !== 2000 || k.gok !== 4000 || k.bitsRejected !== 192) throw Error('campaign: not every attack rejected or not every bit position');
  r.campaign = k;

  // 4. faults: 5 crashes of the receiver's driver, 3 kills of the sender's, then the receiver's driver down for 5 s
  const fs4 = sec('secoc: 4. faults with traffic and attacks');
  const f = experiment(fs4);
  const [ea] = one(fs4, /^ECU A: driver exits in this run: (\d+), running now as pid \d+$/, 'ECU A exits');
  const [eb] = one(fs4, /^ECU B: driver exits in this run: (\d+), running now as pid \d+$/, 'ECU B exits');
  if (ea !== 3 || eb !== 5) throw Error(`faults: driver exits ${ea} on ECU A, ${eb} on ECU B; planned 3 and 5`);
  if (f.gdrop < 1) throw Error('faults: the 5 s outage dropped no frame');
  if (f.slow < 1) throw Error('faults: no verification waited for a restart');
  if (f.n !== 5000 || f.attacks !== 500 || f.atot < 1) throw Error('faults: not the planned run');
  Object.assign(f, { exitsA: ea, exitsB: eb });
  r.faults = f;

  // 5. the receiver while four priority-10 clients load its device; every frame accepted, the load without failures
  r.load = LOADS.map(l => {
    const s = sec(`secoc: 5. load, receiver at ${l}`);
    const e = experiment(s);
    const [cl, secs, , fails] = one(s, /^rate: (\d+) client\(s\) x 65536-byte requests for ([\d.]+) s: (\d+) requests, [\d.]+ requests\/s, [\d.]+ MB\/s, failed (\d+)$/, 'load');
    if (cl !== 4 || fails !== 0 || secs < 16) throw Error(`${l}: the load did not run as planned`);
    if (e.gok !== 2000 || e.lost || e.drop) throw Error(`${l}: ${e.gok} of 2000 accepted`);
    if (e.prio !== +l.match(/priority (\d+)/)[1]) throw Error(`${l}: receiver priority`);
    e.loadRequests = +s.lines.find(l2 => /^rate: /.test(l2)).match(/: (\d+) requests, /)[1];
    return e;
  });
  const q4 = /^in flight +: at most 4 \(-q\), now 0, /m;
  if (!q4.test(text)) throw Error('the -q 4 driver is not in the transcript');
  // the claims docs/SECOC.md makes: priority 30 is verified faster than priority 10 under the same
  // load, and -q 4 lets the load through faster
  if (!(r.load[1].vtMed < r.load[0].vtMed && r.load[1].vtP99 < r.load[0].vtP99)) throw Error('under load, priority 30 is not faster than priority 10');
  if (!(r.load[2].loadRequests > r.load[1].loadRequests)) throw Error('-q 4 did not let more load requests through');

  // the drivers afterwards: no device errors
  const z = sec('secoc series: the drivers afterwards');
  if (z.lines.filter(l => /^errors +: 0$/.test(l)).length !== 2) throw Error('device errors on an ECU');
  return r;
}

function main() {
  const file = process.argv[2] || path.join(__dirname, '..', 'evidence', 'secoc-series.log');
  const text = fs.readFileSync(file, 'utf8').replace(/\r/g, '');
  const r = check(text);

  // altered transcripts that must be rejected
  const mutations = [
    t => t.replace(/^(wrong verdicts +: )0$/m, '$11'),
    t => t.replace(/^(genuine frames accepted +: )4000( \/ 4000)$/m, '$13999$2'),
    t => t.replace(/(  bitflip +: +800 sent, +800 received: +)800( rejected \(bad MAC )(\d+)/, (m, a, b, c) => `${a}799${b}${c - 1}`),
    t => t.replace(/(  replay +: +400 sent, +400 received: +400 rejected \(bad MAC 0, replay 400, malformed 0, unknown id 0\), 0 dropped, )0( accepted)/, '$11$2'),
    t => t.replace(/192 \/ 192 received and rejected/, '191 / 192 received and rejected'),
    t => t.replace(/^(attacker: sent forge )200/m, '$1199'),
    t => t.replace(/^(ECU B: driver exits in this run: )5/m, '$14'),
    t => t.replace(/^(sender: )2000( frames sent, 0 not sent)$/m, '$11999$2'),
    t => t.replace(/^(frames received : )2000$/m, '$12001'),
    t => t.replace(/10000\/10000 device CMAC/, '9999/10000 device CMAC'),
    t => t.replace(/^QEMU emulator version 11\.1\.0/m, 'QEMU emulator version 11.2.0'),
    t => t.replace(/(failed )0$/m, '$11'),
    t => t.replace(/^=== secoc: 2\. period 500 us ===$/m, '=== secoc: 2. period 400 us ==='),
    t => t.replace(/^(genuine frames lost on the bus: )0$/m, '$11'),
    t => t.replace(/^(verify > 100 ms: )(\d+)( frame\(s\))$/m, (m, a, n, b) => `${a}${+n + 1}${b}`),
    t => t.replace(/^secoc series: finished$/m, ''),
  ];
  let rejected = 0;
  for (const [i, f] of mutations.entries()) {
    const t = f(text);
    if (t === text) throw Error(`mutation ${i + 1} did not change the transcript`);
    try { check(t); } catch { rejected++; continue; }
    throw Error(`mutation ${i + 1} was not rejected`);
  }

  const sw = r.sweep.map(e => `${e.period / 1000} ms ${e.rate}/s`).join(', ');
  const total = r.sweep.reduce((a, e) => a + e.gok, 0) + r.campaign.gok + r.faults.gok + r.load.reduce((a, e) => a + e.gok, 0);
  const k = r.campaign.kinds;
  console.log(`PASS SecOC series: device CMAC == RFC 4493 and 2 x 10000 OpenSSL CMACs; ${total} genuine frames accepted, 0 wrong verdicts in all ${r.sweep.length + 5} runs; ` +
    `send period sweep (frames/s reached): ${sw}, 0 lost; ` +
    `campaign: ${r.campaign.atot} attack frames rejected (forge ${k.forge.rej}, wrongkey ${k.wrongkey.rej}, bitflip ${k.bitflip.rej} at all 192 bit positions, replay ${k.replay.rej}, malformed ${k.malformed.rej}, unknown id ${k['unknown id'].rej}); ` +
    `faults: ${r.faults.exitsB} receiver and ${r.faults.exitsA} sender driver exits and a 5 s outage: of ${r.faults.txSent} frames ${r.faults.gok} accepted, ${r.faults.gdrop} dropped and ${r.faults.lost} lost in the full receive buffer (none accepted unchecked), ${r.faults.txNot} not sent, ${r.faults.slow} verifications waited for a restart (longest ${(r.faults.vtMax / 1000).toFixed(0)} ms); ` +
    `under load (4 clients, 64 KiB), verify median/p99: ${r.load.map((e, i) => `${LOADS[i]} ${e.vtMed}/${e.vtP99} us`).join(', ')}; load requests ${r.load[1].loadRequests} at -q 1, ${r.load[2].loadRequests} at -q 4. ` +
    `${rejected} altered transcripts rejected. This checks the saved text only.`);
}

try { main(); } catch (e) { console.error(`FAIL ${e.message}`); process.exit(1); }
