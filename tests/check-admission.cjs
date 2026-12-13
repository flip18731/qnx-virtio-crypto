/* SPDX-License-Identifier: Apache-2.0
 * Check the exact event order in tests/admission-guest.sh. The guest prints
 * its collected supervisor trace after the snapshots. This is a consistency
 * test for the serial output, not proof of the provenance of a transcript.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const cases = ['healthy', 'wrong', 'missing', 'none'];
const lost = 'LAB lost reply: completed=2 bytes=32 replied=1';

function check(text, scenario) {
  assert(cases.includes(scenario));
  const rows = text.replace(/\r/g, '').trimEnd().split('\n').map(s => s.trimEnd());
  let pos = 0;
  function expect(item) {
    const row = rows[pos++];
    const m = typeof item === 'string' ? row === item : row?.match(item);
    assert(m, 'line '+pos+' expected '+item+', got '+row);
    return m;
  }
  const drivers = new Set();
  const clients = new Set();
  function start(index) {
    const [,pid] = expect(new RegExp('^vcrypto-pair: index='+index+' pid=([1-9][0-9]*)$'));
    assert(!drivers.has(pid), 'duplicate driver PID');
    drivers.add(pid);
  }
  function absent(index) {
    expect('devc-vcrypto: error: cannot initialise virtio-crypto device #'+index+': No such device');
    expect('vcrypto-pair: quarantined index='+index+' before registration');
  }
  function stream(ok) {
    const [,pid] = expect(/^CLIENT pid=([1-9]\d*) provider=vcrypto$/);
    assert(!clients.has(pid), 'duplicate client PID across separate streams');
    clients.add(pid);
    expect('CLIENT block=1 matches NIST');
    if (!ok) {
      expect('CLIENT failed block=2 error=-5 verified=1');
      return;
    }
    expect('CLIENT block=2 matches NIST');
    expect('CLIENT block=3 matches NIST');
    expect('CLIENT pid='+pid+' verified=3 bytes=48');
  }
  function snap(name, count) {
    expect('SNAP '+name);
    const [,address,irq] = expect(/^virtio-mmio +: (0x[0-9a-f]+) irq (\d+) \(interrupt service thread\)$/);
    expect(/^sessions open +: 0$/);
    expect(new RegExp('^requests +: '+count+'$'));
    expect(new RegExp('^bytes +: '+16*count+'$'));
    expect(/^errors +: 0$/);
    expect('startup AES-CBC: PASS (6 requests, 192 bytes)');
    return [address,irq];
  }
  expect(/^QNX .+ 8\.0\.0 .+ QEMU_virt aarch64le$/);
  expect('CASE '+scenario);
  if (scenario === 'none') {
    for (const index of [0,1]) {
      start(index);
      absent(index);
    }
    expect('vcrypto-pair: no qualified device');
    expect('NO DEVICE exit=78 path=absent');
  } else {
    if (scenario === 'healthy') {
      expect('CONTROL without supervisor');
      stream(false);
      expect(lost);
      expect('END CONTROL');
    }
    const a = snap('initial',0);
    stream(true);
    const resumed = snap('recovered',2);
    if (scenario === 'healthy') {
      assert.notEqual(a[0], resumed[0]);
      assert.notEqual(a[1], resumed[1]);
    } else assert.deepEqual(resumed, a);
    assert.deepEqual(snap('next',0), a);
    stream(true);
    assert.deepEqual(snap('final',3), a);
    start(0);
    expect(lost);
    expect('vcrypto-supervise: devc-vcrypto exited (status 77), restart #1');
    start(1);
    if (scenario === 'wrong') {
      expect('LAB altered self-test result: operation=6 status=0');
      expect('devc-vcrypto: error: startup AES-256-CBC decrypt mismatch');
      expect('devc-vcrypto: error: device #1 refused before registration: Input/output error');
      expect('vcrypto-pair: quarantined index=1 before registration');
    }
    if (scenario === 'missing') absent(1);
    if (scenario !== 'healthy') start(0);
    if (rows[pos] === 'Killed') pos++;
    expect('vcrypto-supervise: devc-vcrypto exited (status 137), restart #2');
    start(0);
  }
  expect('ADMISSION COMPLETE');
  assert.equal(pos, rows.length, 'unexpected extra events');
  return {scenario, driverStarts:drivers.size};
}

function negativeTests(text, scenario) {
  // Dropping any mandatory line must invalidate the run.
  const lines = text.trimEnd().split('\n');
  let rejected = 0;
  function reject(changed) {
    assert.throws(() => check(changed, scenario), assert.AssertionError);
    rejected++;
  }
  for (let n=0; n<lines.length; n++) {
    if(lines[n].trim() !== 'Killed') reject(lines.filter((_,i)=>i!==n).join('\n'));
  }
  for (const [pattern,replacement] of [
    [/startup AES-CBC: PASS/,'startup AES-CBC: disabled'],
    [/^bytes +: 32$/m,'bytes : 48'],
    [/^CLIENT pid=\d+ verified=3/m,'CLIENT pid=0 verified=3'],
    [/quarantined index=1/,'quarantined index=0'],
    [/exit=78 path=absent/,'exit=0 path=present'],
    [/operation=6 status=0/,'operation=6 status=1']
  ]) if (pattern.test(text)) reject(text.replace(pattern,replacement));
  reject(text+'\nUNEXPECTED EVENT');
  return rejected;
}

module.exports={check,negativeTests};
if (require.main===module) {
  const dir=process.argv[2] || path.join(__dirname,'../evidence');
  for(const name of cases) {
    const text=fs.readFileSync(path.join(dir,'admission-'+name+'.log'),'utf8').replace(/\r/g,'');
    console.log('PASS',check(text,name),negativeTests(text,name),'altered transcripts rejected');
  }
}
