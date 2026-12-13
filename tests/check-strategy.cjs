#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Checks a strategy-matrix transcript (tests/strategy-guest.sh) and prints the
 * comparison table. Node.js 20+, no packages. This checks the saved text only.
 *   node tests/check-strategy.cjs [evidence/strategy-run.log]
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const FAULTS = ['healthy', 'exit-before', 'exit-after', 'error-status', 'wrong-a', 'wrong-b', 'wrong-both'];
const STRATEGIES = ['single', 'standby', 'dual'];
// What each strategy is expected to do. "refused" always means: nothing published,
// the previous image kept.
const EXPECT = {
  'healthy':      { single: 'installed', standby: 'installed', dual: 'installed' },
  'exit-before':  { single: 'installed', standby: 'installed', dual: 'installed' },
  'exit-after':   { single: 'installed', standby: 'installed', dual: 'installed' },
  'error-status': { single: 'installed', standby: 'installed', dual: 'installed' },
  'wrong-a':      { single: 'refused',   standby: 'installed', dual: 'installed' },
  'wrong-b':      { single: 'installed', standby: 'installed', dual: 'installed' },
  'wrong-both':   { single: 'refused',   standby: 'refused',   dual: 'refused' },
};

function check(text) {
  if (!/^QNX .+QEMU_virt aarch64le$/m.test(text)) throw Error('missing Arm guest banner');
  if (!/^STRATEGY COMPLETE$/m.test(text)) throw Error('run did not complete');
  if (/^STRATEGY FAIL/m.test(text)) throw Error('guest reported a failure');
  const src = text.match(/^SOURCE ([0-9a-f]{64})$/m);
  if (!src) throw Error('missing source digest');
  const lines = text.split('\n');
  const rows = {};
  let cost = null, n = 0;
  for (const l of lines) {
    let m;
    if ((m = l.match(/^COST strategy=(\w+) requests_a=(\d+) requests_b=(\d+) bytes_a=(\d+) bytes_b=(\d+)$/)))
      cost = { s: m[1], a: +m[2], b: +m[3] };
    if ((m = l.match(/^RESULT fault=([\w-]+) strategy=(\w+) outcome=(installed|refused) image=(matches-source|previous-kept)$/))) {
      const [, f, s, o, img] = m;
      if (!FAULTS.includes(f) || !STRATEGIES.includes(s)) throw Error('unknown case ' + l);
      if ((o === 'installed') !== (img === 'matches-source')) throw Error('outcome and image disagree: ' + l);
      if (!cost || cost.s !== s) throw Error('missing COST line before ' + l);
      rows[f] ??= {};
      if (rows[f][s]) throw Error('duplicate ' + l);
      rows[f][s] = { outcome: o, requests: cost.a + cost.b, a: cost.a, b: cost.b };
      cost = null; n++;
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
  if (h.single.requests !== 33 || h.standby.requests !== 33 || h.dual.requests !== 66)
    throw Error('unexpected healthy request counts');
  return rows;
}

function table(rows) {
  const out = ['| Fault | single | standby | dual |', '|---|---|---|---|'];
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
  ];
  for (const mut of muts) { const t = mut(text); if (t === text) continue; try { check(t); } catch { rejected++; } }
  console.log(`PASS 21 results match the expected outcomes. ${rejected} altered transcripts rejected. This checks the saved text only.`);
}
module.exports = { check, table };
