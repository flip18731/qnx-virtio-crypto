#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a transcript of the MSI-X test matrix (tests/msix-guest.sh, docs/MSIX.md), and the
 * transcript of its two device variants (one vector, no MSI-X capability).
 * Node.js 20+, no packages. This checks the saved text only.
 *   node tests/check-msix.cjs [evidence/msix-run.log [evidence/msix-variants.log]]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

// case -> does the driver end up on MSI-X, is the fault injected, how many checks
const PLAN = {
  1: { msix: true, lab: false, oks: 5 }, 2: { msix: false, lab: false, oks: 4 }, 3: { msix: true, lab: false, oks: 4 },
  4: { msix: false, lab: false, oks: 4 }, 5: { msix: false, lab: true, oks: 4 }, 6: { msix: false, lab: true, oks: 4 },
  7: { msix: false, lab: true, oks: 4 }, 8: { msix: true, lab: true, oks: 4 }, 9: { msix: true, lab: false, oks: 3 },
};

function cases(text) {
  const out = {};
  let cur = null;
  for (const l of text.replace(/\r/g, '').split('\n')) {
    const m = l.match(/^CASE (\d+) {2}(.+)$/);
    if (m) { cur = { n: +m[1], title: m[2], lines: [] }; if (out[cur.n]) throw Error(`case ${cur.n} appears twice`); out[cur.n] = cur; continue; }
    if (/^RESULT /.test(l)) cur = null;
    if (cur) cur.lines.push(l);
  }
  return out;
}
function one(c, re, what) {
  const hits = c.lines.filter(l => re.test(l));
  if (hits.length !== 1) throw Error(`case ${c.n}: expected exactly one ${what}, found ${hits.length}`);
  return hits[0].match(re);
}

function check(text) {
  if (!/^QNX \S+ 8\.0\.0 .* x86_64$/m.test(text)) throw Error('missing QNX 8.0 x86_64 banner');
  if (/\bFAIL\b/.test(text)) throw Error('a failed check is in the transcript');
  const C = cases(text), r = {};
  let oks = 0, vectors = null, work = null;
  for (const n of Object.keys(PLAN).map(Number)) {
    const c = C[n], p = PLAN[n];
    if (!c) throw Error('missing case ' + n);
    const ok = c.lines.filter(l => /^ {2}ok {4}\S/.test(l)).length;
    if (ok !== p.oks) throw Error(`case ${n}: ${ok} checks passed, expected ${p.oks}`);
    oks += ok;
    const lab = c.lines.filter(l => /^ {2}\| LAB msix: /.test(l)).length;
    if (p.lab ? lab !== 1 : lab !== 0) throw Error(`case ${n}: ${p.lab ? 'the injected fault is not announced' : 'an injected fault in a case that must be real'}`);
    one(c, /^ {2}KAT: 0 failed; cross-check: 0\/\d+ requests failed$/, 'correct crypto result');
    const irq = one(c, /^ {2}pci +: B\d+:D\d+:F\d+ \(1af4:1054\) irq (\d+) \((.+)\)$/, 'status line');
    const how = p.msix ? 'MSI-X, 2 vectors, interrupt service thread' : 'interrupt service thread';
    if (irq[2] !== how) throw Error(`case ${n}: the driver reports "${irq[2]}", expected "${how}"`);
    one(c, new RegExp(`^  \\| devc-vcrypto: attached to IRQ ${irq[1]} \\(${how.replace(/[()]/g, '\\$&')}\\)$`), 'attach line with the same interrupt');
    const d = one(c, /^ {2}completions +: (\d+) at once, (\d+) woken by interrupt, (\d+) by the lost-interrupt watchdog, 0 by spin \(-s\)$/, 'completion counters');
    const cfg = +one(c, /^ {2}configuration-change interrupts handled: (\d+)$/, 'configuration-change counter')[1];
    const [once, byIrq, byWd] = [+d[1], +d[2], +d[3]];
    const v = c.lines.map(l => l.match(/MSI-X: 2 vectors, IRQ (\d+) for the virtqueues, IRQ (\d+) for configuration changes/)).find(Boolean);
    if (n === 8) {
      // completions arrive on the wrong vector: nobody is woken, the watchdog finds each one,
      // and every completion is one stray configuration interrupt
      if (byIrq !== 0 || byWd === 0 || cfg < byWd || cfg > once + byWd) throw Error(`case 8: counters ${once}/${byIrq}/${byWd}, configuration ${cfg} do not show the watchdog path`);
    } else {
      if (byWd !== 0 || byIrq === 0 || cfg !== 0) throw Error(`case ${n}: counters ${once}/${byIrq}/${byWd}, configuration ${cfg}: expected interrupts only`);
    }
    if (p.msix) {
      if (!v || v[1] === v[2] || v[1] !== irq[1]) throw Error(`case ${n}: the two vectors are not reported`);
      if (!vectors) vectors = v.slice(1, 3).join('/');
      else if (vectors !== v.slice(1, 3).join('/')) throw Error(`case ${n}: other interrupt numbers than in case 1`);
    } else if (+irq[1] >= 256) throw Error(`case ${n}: interrupt ${irq[1]} is not the PCI line`);
    // the same work in the full cases, whichever way the interrupt arrives
    if ([1, 2, 4, 5, 6, 7].includes(n)) { if (work === null) work = once + byIrq; else if (work !== once + byIrq) throw Error(`case ${n}: ${once + byIrq} device requests, expected ${work}`); }
    r[n] = { irq: +irq[1], atOnce: once, byInterrupt: byIrq, byWatchdog: byWd, configInterrupts: cfg };
  }
  if (Object.keys(C).length !== 9) throw Error('unexpected extra case');
  // what each fallback said
  one(C[2], /MSI-X not tried \(-I intx\): INTx line, IRQ \d+$/, 'note that MSI-X was not tried');
  if (C[3].lines.some(l => /^ {2}\| devc-vcrypto: .*still enabled/.test(l))) throw Error('case 3: MSI-X was left enabled by a killed driver');
  one(C[4], /MSI-X capability module not loaded \(.*PCI_ERR_NO_MODULE.*\): the INTx line is used$/, 'missing-module message');
  one(C[5], /MSI-X not enabled \(.*PCI_ERR_CAP_NIRQ/, 'no-vectors message');
  one(C[6], /the device did not take MSI-X vector \d+ for queue 0$/, 'refused queue vector');
  one(C[7], /the device did not take MSI-X vector \d+ for configuration changes$/, 'refused configuration vector');
  one(C[1], /^ +2 vcrypto-irq +63f $/, 'completion thread at priority 63, FIFO');
  one(C[1], /^ +3 vcrypto-cfg +10f $/, 'configuration thread at priority 10, FIFO');
  const res = text.match(/^RESULT msix: (\d+) checks passed, (\d+) failed$/m);
  if (!res || +res[1] !== oks || res[2] !== '0') throw Error('the result line does not match the checks in the transcript');
  r.checks = oks; r.vectors = vectors; r.requestsPerFullCase = work;
  return r;
}

// ---- the two device variants: QEMU started with vectors=1 and with vectors=0 ----
// variant -> per part: is the driver on MSI-X, how many checks
const VPLAN = {
  'one-vector': [{ msix: true, oks: 6 }, { msix: true, oks: 4 }, { msix: false, oks: 4 }],
  'no-msix': [{ msix: false, oks: 6 }, { msix: false, oks: 3 }],
};
function checkVariants(text) {
  text = text.replace(/\r/g, '');
  if (/\bFAIL\b/.test(text)) throw Error('a failed check is in the variants transcript');
  const r = {};
  let checks = 0;
  for (const name of Object.keys(VPLAN)) {
    const res = text.match(new RegExp(`^RESULT msix ${name}: (\\d+) checks passed, (\\d+) failed$`, 'm'));
    if (!res) throw Error(`variants: no result line for ${name}`);
    const begin = text.lastIndexOf('\nQNX ', res.index), end = res.index;
    if (begin < 0) throw Error(`variants: no QNX banner before the ${name} run`);
    const run = text.slice(begin + 1, end).split('\n');
    if (!/^QNX \S+ 8\.0\.0 .* x86_64$/.test(run[0])) throw Error(`variants: ${name}: missing QNX 8.0 x86_64 banner`);
    // what pci-tool says about the device, before any driver runs
    const caps = run.filter(l => /^ {2}pci-tool: /.test(l));
    if (!caps.some(l => /Capabilities list \(\d+\):$/.test(l))) throw Error(`variants: ${name}: no capability list from pci-tool`);
    const hasCap = caps.some(l => /\b11 \(MSI-X\)/.test(l));
    if (hasCap !== (name === 'one-vector')) throw Error(`variants: ${name}: pci-tool ${hasCap ? 'lists' : 'does not list'} an MSI-X capability`);
    // the parts
    const parts = [];
    for (const l of run) {
      const m = l.match(new RegExp(`^VARIANT ${name}, (\\d+) {2}\\S`));
      if (m) { if (+m[1] !== parts.length + 1) throw Error(`variants: ${name}: part ${m[1]} out of order`); parts.push({ n: name + ' ' + m[1], lines: [] }); }
      else if (/^VARIANT /.test(l)) throw Error(`variants: ${name}: a part of another variant`);
      else if (parts.length) parts[parts.length - 1].lines.push(l);
    }
    const plan = VPLAN[name];
    if (parts.length !== plan.length) throw Error(`variants: ${name}: ${parts.length} parts, expected ${plan.length}`);
    let oks = 0, vector = null, first = null;
    const work = [];
    parts.forEach((c, i) => {
      const p = plan[i];
      const ok = c.lines.filter(l => /^ {2}ok {4}\S/.test(l)).length;
      if (ok !== p.oks) throw Error(`variants: ${c.n}: ${ok} checks passed, expected ${p.oks}`);
      oks += ok;
      one(c, /^ {2}KAT: 0 failed; cross-check: 0\/\d+ requests failed$/, 'correct crypto result');
      const irq = one(c, /^ {2}pci +: B\d+:D\d+:F\d+ \(1af4:1054\) irq (\d+) \((.+)\)$/, 'status line');
      const how = p.msix ? 'MSI-X, 1 vector, interrupt service thread' : 'interrupt service thread';
      if (irq[2] !== how) throw Error(`variants: ${c.n}: the driver reports "${irq[2]}", expected "${how}"`);
      one(c, new RegExp(`^  \\| devc-vcrypto: attached to IRQ ${irq[1]} \\(${how.replace(/[()]/g, '\\$&')}\\)$`), 'attach line with the same interrupt');
      const d = one(c, /^ {2}completions +: (\d+) at once, (\d+) woken by interrupt, (\d+) by the lost-interrupt watchdog, 0 by spin \(-s\)$/, 'completion counters');
      const cfg = +one(c, /^ {2}configuration-change interrupts handled: (\d+)$/, 'configuration-change counter')[1];
      if (+d[3] !== 0 || +d[2] === 0 || cfg !== 0) throw Error(`variants: ${c.n}: counters ${d[1]}/${d[2]}/${d[3]}, configuration ${cfg}: expected interrupts only`);
      work.push(+d[1] + +d[2]);
      const drv = c.lines.filter(l => /^ {2}\| devc-vcrypto: /.test(l));
      if (p.msix) {
        const v = drv.map(l => l.match(/MSI-X: 1 vector, IRQ (\d+) for the virtqueues$/)).find(Boolean);
        if (!v || v[1] !== irq[1] || +v[1] < 256) throw Error(`variants: ${c.n}: the single vector is not reported`);
        if (vector === null) vector = v[1]; else if (vector !== v[1]) throw Error(`variants: ${c.n}: another interrupt number than in part 1`);
        if (drv.some(l => /still enabled|2 vectors|configuration changes/.test(l))) throw Error(`variants: ${c.n}: unexpected driver line about MSI-X`);
      } else {
        if (+irq[1] >= 256) throw Error(`variants: ${c.n}: interrupt ${irq[1]} is not the PCI line`);
        const tried = drv.filter(l => /MSI-X/.test(l));
        if (name === 'no-msix' ? tried.length !== 0 : !(tried.length === 1 && /MSI-X not tried \(-I intx\): INTx line, IRQ \d+$/.test(tried[0])))
          throw Error(`variants: ${c.n}: unexpected driver line about MSI-X`);
      }
      if (i === 0) {
        first = +irq[1];
        one(c, /^ +2 vcrypto-irq +63f $/, 'completion thread at priority 63, FIFO');
        if (c.lines.some(l => /vcrypto-cfg/.test(l))) throw Error(`variants: ${c.n}: a configuration thread exists`);
      }
    });
    if (new Set(work.slice(1)).size > 1) throw Error(`variants: ${name}: the short parts did not do the same work`);
    if (+res[1] !== oks || res[2] !== '0') throw Error(`variants: ${name}: the result line does not match the checks in the transcript`);
    checks += oks;
    r[name] = { checks: oks, irq: first, requestsFullPart: work[0] };
  }
  if ((text.match(/^RESULT msix /gm) || []).length !== 2 || (text.match(/^VARIANT /gm) || []).length !== 5) throw Error('variants: unexpected extra run or part');
  if (r['one-vector'].requestsFullPart !== r['no-msix'].requestsFullPart) throw Error('variants: the two devices did not get the same work');
  r.checks = checks;
  return r;
}

if (require.main === module) {
  const file = process.argv[2] || path.join(__dirname, '..', 'evidence', 'msix-run.log');
  const text = fs.readFileSync(file, 'utf8');
  const r = check(text);
  console.log(r);
  let rejected = 0, total = 0;
  const muts = [
    t => t.replace(/^ {2}ok {4}no configuration-change interrupt was invented\n/m, ''),
    t => t.replace(/981 woken by interrupt, 0 by the lost-interrupt watchdog/, '981 woken by interrupt, 4 by the lost-interrupt watchdog'),
    t => t.replace(/^CASE 4 [^\n]*\n(?: [^\n]*\n)*/m, ''),
    t => t.replace(/^ {2}\| LAB msix: completions are routed[^\n]*\n/m, ''),
    t => t.replace(/^(CASE 4 [^\n]*\n)/m, '$1  | LAB msix: something injected\n'),
    t => t.replace(/0 woken by interrupt, 355 by the lost-interrupt watchdog/, '355 woken by interrupt, 0 by the lost-interrupt watchdog'),
    t => t.replace(/handled: 358$/m, 'handled: 0'),
    t => t.replace(/^RESULT msix: 36 checks passed, 0 failed$/m, 'RESULT msix: 35 checks passed, 1 failed'),
    t => t.replace(/cross-check: 0\/15 requests failed/, 'cross-check: 2/15 requests failed'),
    t => t.replace(/the device did not take MSI-X vector 8 for queue 0/, 'the device took MSI-X vector 8 for queue 0'),
    t => t.replace(/(CASE 6[\s\S]*?)irq 10 \(interrupt service thread\)/, '$1irq 260 (MSI-X, 2 vectors, interrupt service thread)'),
    t => t.replace(/(CASE 9[\s\S]*?)IRQ 260 for the virtqueues, IRQ 259/, '$1IRQ 262 for the virtqueues, IRQ 261'),
    t => t.replace(/vcrypto-irq {11}63f/, 'vcrypto-irq           10r'),
    t => t.replace(/(CASE 5[\s\S]*?)14 at once, 974 woken/, '$114 at once, 500 woken'),
  ];
  for (const mut of muts) { const t = mut(text); if (t === text) continue; total++; try { check(t); } catch { rejected++; } }
  if (rejected !== total || total < 12) { console.error(`FAIL only ${rejected} of ${total} altered transcripts rejected`); process.exit(1); }
  console.log(`PASS 9 MSI-X cases, ${r.checks} checks: two vectors (${r.vectors}) or a stated fallback to the interrupt line, the same ${r.requestsPerFullCase} device requests either way, 0 found by the watchdog except with completions on the wrong vector (${r[8].byWatchdog} found, ${r[8].byInterrupt} woken). ${rejected} altered transcripts rejected. This checks the saved text only.`);

  const vfile = process.argv[3] || (process.argv[2] ? null : path.join(__dirname, '..', 'evidence', 'msix-variants.log'));
  if (vfile) {
    const vtext = fs.readFileSync(vfile, 'utf8');
    const v = checkVariants(vtext);
    console.log(v);
    if (v['one-vector'].requestsFullPart !== r.requestsPerFullCase) { console.error('FAIL the variants did not run the same work as the matrix'); process.exit(1); }
    let vrej = 0, vtot = 0;
    const vmuts = [
      x => x.replace(/^ {2}ok {4}there is no thread for configuration changes\n/m, ''),
      x => x.replace(/woken by interrupt, 0 by the lost-interrupt watchdog/, 'woken by interrupt, 3 by the lost-interrupt watchdog'),
      x => x.replace(/^ {2}pci-tool: +11 \(MSI-X\)[^\n]*\n/m, '  pci-tool: 09 (VEND) --> 09 (VEND)\n'),
      x => x.replace(/(vectors=0[\s\S]*?pci-tool: )09 \(VEND\)/, '$111 (MSI-X) --> 09 (VEND)'),
      x => x.replace(/(VARIANT no-msix, 1[\s\S]*?)irq 10 \(interrupt service thread\)/, '$1irq 259 (MSI-X, 1 vector, interrupt service thread)'),
      x => x.replace(/(VARIANT one-vector, 2[\s\S]*?)MSI-X: 1 vector, IRQ (\d+) for/, '$1MSI-X: 1 vector, IRQ 261 for'),
      x => x.replace(/^VARIANT one-vector, 3 [^\n]*\n(?: [^\n]*\n)*/m, ''),
      x => x.replace(/^RESULT msix no-msix: (\d+) checks passed, 0 failed$/m, 'RESULT msix no-msix: 8 checks passed, 1 failed'),
      x => x.replace(/(VARIANT no-msix, 2[\s\S]*?)cross-check: 0\/30/, '$1cross-check: 1/30'),
      x => x.replace(/(VARIANT one-vector, 1[\s\S]*?vcrypto-irq +63f \n)/, '$1    3 vcrypto-cfg           10f \n'),
      x => x.replace(/(VARIANT no-msix, 1[^\n]*\n(?: [^\n]*\n)*?)( {2}\| devc-vcrypto: attached)/, '$1  | devc-vcrypto: MSI-X: 1 vector, IRQ 259 for the virtqueues\n$2'),
    ];
    for (const mut of vmuts) { const x = mut(vtext); if (x === vtext) continue; vtot++; try { checkVariants(x); } catch { vrej++; } }
    if (vrej !== vtot || vtot < 10) { console.error(`FAIL only ${vrej} of ${vtot} altered variant transcripts rejected`); process.exit(1); }
    console.log(`PASS 2 device variants, ${v.checks} checks: with one MSI-X vector (IRQ ${v['one-vector'].irq}) it carries the virtqueues and there is no configuration thread; without the capability the driver runs on the interrupt line and reports nothing; the same ${v['one-vector'].requestsFullPart} device requests as in the matrix, 0 found by the watchdog. ${vrej} altered transcripts rejected.`);
  }
}
module.exports = { check, checkVariants };
