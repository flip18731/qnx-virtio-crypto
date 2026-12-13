/* SPDX-License-Identifier: Apache-2.0
 * Strict offline consistency checks for one disposable VCOTA2 guest.
 * These checks do not authenticate the recording or benchmark the OS.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

function check(input) {
  const lines = input.replace(/\r/g,'').trimEnd().split('\n').map(s=>s.trimEnd());
  let pos = 0;
  function expect(pattern) {
    const row = lines[pos++];
    if (typeof pattern === 'string') return assert.equal(row, pattern, 'line '+pos+' expected '+pattern);
    const match = row?.match(pattern);
    assert(match, 'line '+pos+' expected '+pattern+' got '+row);
    return match;
  }
  const pids = new Set(), addresses = [], irqs = [];
  function pair() {
    const [,pid,a,b] = expect(/^PAIR pid=([1-9]\d*) bus=1 A=(0x[a-f0-9]+) B=(0x[a-f0-9]+)$/);
    assert(!pids.has(pid));
    pids.add(pid);
    assert.notEqual(Number(a),Number(b));
    if (!addresses.length) addresses.push(a,b);
    assert.deepEqual([a,b], addresses);
    return pid;
  }
  function snap(i, requests, bytes) {
    expect('SNAP '+(i?'b':'a'));
    const [,address,irq] = expect(/^virtio-mmio +: (0x[a-f0-9]+) irq (\d+) \(interrupt service thread\)$/);
    assert.equal(address,addresses[i]);
    irqs[i] ??= irq;
    assert.equal(irqs[i],irq);
    if (i) assert.notEqual(irqs[0],irqs[1]);
    expect(/^sessions open +: 0$/);
    expect(new RegExp('^requests +: '+requests+'$'));
    expect(new RegExp('^bytes +: '+bytes+'$'));
    expect(/^errors +: 0$/);
    expect('startup AES-CBC: PASS (6 requests, 192 bytes)');
  }
  expect(/^QNX .+ 8\.0\.0 .+ QEMU_virt aarch64le$/);
  expect('CASE prepare');
  expect('wrote demo.keys (AES-256 key + HMAC-SHA256 key, mode 0600)');
  const old = expect(/^([a-f0-9]{64})  current\.img$/)[1];
  const source = expect(/^([a-f0-9]{64})  source\.img$/)[1];
  assert.notEqual(old,source);
  expect('SEALED2 bytes=4194304');
  function rejected(reason) {
    expect('REFUSE '+reason);
    expect('vcota2: install aborted before publication');
    expect(old+'  current.img');
  }
  const flip = 'LAB flip request=2 status=0';
  const installed = 'INSTALLED2 readback=verified bytes=4194304';
  const unready = 'need two distinct startup-checked devices';
  expect('CASE tamper');
  rejected('package authentication or layout');
  expect('CASE unavailable');
  rejected(unready);
  expect('CASE unchecked');
  expect('startup AES-CBC: disabled (0 requests, 0 bytes)');
  rejected(unready);
  expect('CASE identical-error');
  pair();
  rejected('chunk=2 digest mismatch');
  snap(0,2,65536);
  snap(1,2,65536);
  expect(flip);
  expect(flip);
  expect('CASE failed-repair');
  pair();
  expect('ISOLATE lane=A chunk=2 reference=verified');
  rejected('repair lane=B chunk=2');
  snap(0,2,65536);
  snap(1,3,98304);
  expect(flip);
  expect('LAB flip request=3 status=0');
  expect('CASE readback');
  const staged = pair();
  expect('VERIFIED pid='+staged+' chunks=129 dual=129 recoveries=0 repairs=0');
  expect('LAB altered staging file after sync');
  rejected('staged image digest mismatch');
  snap(0,129,4194320);
  snap(1,129,4194320);
  expect('CASE boundaries');
  for(const size of [0,1,15,16,17,32767,32768,32769]) expect('MATCH size='+size);
  expect('CASE reverse');
  const reverse = pair();
  expect('ISOLATE lane=A chunk=2 reference=verified');
  expect('REPAIR lane=B chunk=2 bytes=32768');
  expect('VERIFIED pid='+reverse+' chunks=129 dual=2 recoveries=0 repairs=1');
  expect(installed);
  expect(source+'  reverse.img');
  snap(0,2,65536);
  snap(1,130,4227088);
  expect(flip);
  expect('CASE stress');
  const client = expect(/^CLIENT pid=([1-9]\d*)$/)[1];
  assert.equal(pair(),client);
  const samples = [];
  for(let n=2; n<=101; ++n){
    const [,chunk,us] = expect(/^RECOVER lane=\/dev\/vcrypto-a chunk=(\d+) us=([1-9]\d*)$/);
    assert.equal(Number(chunk),n);
    assert(Number.isSafeInteger(Number(us)));
    samples.push(Number(us));
  }
  expect('ISOLATE lane=B chunk=105 reference=verified');
  expect('REPAIR lane=A chunk=105 bytes=32768');
  expect('VERIFIED pid='+client+' chunks=129 dual=105 recoveries=100 repairs=1');
  expect(installed);
  for(let i=0; i<100; ++i) {
    const pid = expect(/^LAB lost pid=([1-9]\d*) completed=2 replied=1$/)[1];
    assert(!pids.has(pid),'duplicate or reused PID');
    pids.add(pid);
  }
  expect('LAB flip request=105 status=0');
  // Last A starts at chunk 101 and repeats 105. Chunk 129 has just padding.
  snap(0,30,29*32768+16);
  snap(1,105,105*32768);
  expect(source+'  current.img');
  expect('RESILIENCE COMPLETE');
  assert.equal(pos,lines.length,'extra records');
  samples.sort((a,b)=>a-b);
  return {source, preservedOnFailure:6, boundaries:8, recovered:samples.length,
    recoveryUs:{median:(samples[49]+samples[50])/2, p95:samples[94], p99:samples[98], max:samples[99]}};
}
function negativeTests(input){
  const lines = input.replace(/\r/g,'').trimEnd().split('\n');
  for(let i=0;i<lines.length;++i) {
    const changed = lines.filter((_,k)=>k!==i).join('\n');
    assert.throws(()=>check(changed),assert.AssertionError,'missing row accepted: '+i);
  }
  const log = lines.join('\n');
  const edits = [
    [/status=0/,'status=1'], [/us=\d+/,'us=0'], [/chunk=101 /,'chunk=100 '],
    [/sessions open +: 0/,'sessions open  : 1'], [/lane=A chunk=105/,'lane=B chunk=105'],
    [/readback=verified/,'readback=unchecked'], [/B=0x\w+/,log.match(/A=(0x\w+)/)[0].replace('A=','B=')],
    [/[a-f0-9]{64}  current.img\nRESILIENCE COMPLETE/,log.match(/^[a-f0-9]{64}  current.img$/m)[0]+'\nRESILIENCE COMPLETE'],
    [/pid=\d+ completed=2 replied=1\nLAB lost pid=\d+/,'pid=7 completed=2 replied=1\nLAB lost pid=7']
  ];
  for (const [pattern,value] of edits) {
    const changed = log.replace(pattern,value);
    assert.notEqual(changed, log);
    assert.throws(()=>check(changed),assert.AssertionError);
  }
  return lines.length + edits.length;
}
module.exports={check,negativeTests};
if (require.main===module) {
  const log=fs.readFileSync(process.argv[2] || path.join(__dirname,'../evidence/resilience.log'),'utf8');
  console.log('PASS',check(log));
  console.log('Altered transcripts rejected:',negativeTests(log));
}
