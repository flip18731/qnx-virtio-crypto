/* SPDX-License-Identifier: Apache-2.0
 * Offline consistency check for the specific demo-pair.cjs scenario.
 * No QNX SDK, emulation or third-party packages are needed for this check.
 */
'use strict';
const fs = require('node:fs'), path = require('node:path');
const assert = require('node:assert/strict');

function one(text, pattern) {
  const matches = [...text.matchAll(new RegExp(pattern.source, 'gm'))];
  assert.equal(matches.length, 1, 'Expected exactly one match for '+pattern.source);
  return matches[0];
}
function sha(text, file) {
  return one(text, new RegExp('^([a-f0-9]{64}) +'+file+'\\.img$'))[1];
}
function field(text, label) {
  return Number(one(text, new RegExp('^'+label+' +: (\\d+)$'))[1]);
}
function snapshot(text, name) {
  const block = one(text, new RegExp('^SNAP '+name+'\\n([\\s\\S]*?)^END SNAP$'))[1];
  const [,address,irq] = one(block, /^virtio-mmio +: (0x[\da-f]+) irq (\d+) \(interrupt service thread\)$/);
  one(block, /^device status +: ready$/);
  one(block, /^cipher algos +: aes-cbc *$/);
  assert.equal(field(block,'errors'),0);
  return {address,irq:Number(irq),bytes:field(block,'bytes'),requests:field(block,'requests'),sessions:field(block,'sessions open')};
}
function check(input, requireStartup = false) {
  const text = input.replace(/\r/g,'').trimEnd();
  assert.match(text,/^QNX .+ 8\.0\.0 .+ QEMU_virt aarch64le\n/);
  assert.doesNotMatch(text,/PAIR FAIL|\[FAIL\]|PART LEFT|selftest FAILED|requests ok=n|^round trip .+FAILED/m);
  one(text,/^\d+ round trips, \d+ failed$/);
  one(text,/^selftest .+$/);
  one(text,/^vcota: install failed .+$/);
  one(text,/^PAIR COMPLETE$/);
  assert(text.endsWith('\nPAIR COMPLETE'));
  const sections = text.split(/^CASE (\w+)\n/m);
  const names = sections.filter((_,i)=>i%2);
  assert.deepEqual(names,['prepare','fallback','refused','misrouted','provisioned','interrupted','switched','before','concurrent','after','cleanup']);
  const p = Object.fromEntries(names.map((s,i)=>[s,sections[2*i+2]]));
  const size = Number(one(p.prepare,/^SEALED +(\d+)$/)[1]);
  // VCOTA1 contains a 32-byte header, padded CBC ciphertext and 32-byte MAC.
  const body = size-64;
  assert.equal(body,6291456+16);
  const old=sha(p.prepare,'previous'),source=sha(p.prepare,'source');
  assert.notEqual(old,source);
  one(p.fallback,/^decrypting on openssl-3 \(tag hw\)$/);
  one(p.fallback,/^installed fallback\.img: 6291456 bytes$/);
  assert.equal(sha(p.fallback,'fallback'),source);
  for (const test of [p.refused,p.misrouted]) {
    const refusals=test.match(/^provider policy: refused openssl-3 for aes-256-cbc \(tag hw\), vcrypto required$/gm);
    assert.equal(refusals?.length,test===p.refused ? 2 : 1);
    one(test,/^No output$/);
    assert.doesNotMatch(test,/^decrypting on|^installed /m);
  }
  for (const test of [p.fallback,p.switched,p.provisioned,p.concurrent]) {
    one(test,/^installed .+$/);
    one(test,/^decrypting on .+$/);
  }
  one(p.refused,/^provider policy: refused openssl-3 for aes-128-cbc \(tag hw\), vcrypto required$/);
  one(p.refused,/^VCRYPTO_REQUIRE_DEVICE must be 0 or 1$/);
  assert.equal(snapshot(p.misrouted,'ONLINE').bytes,0);
  for(const test of [p.provisioned,p.interrupted,p.switched,p.concurrent]){
    one(test,/^decrypting on vcrypto \(tag hw\)$/);
    const auth=one(test,/^authenticated: HMAC-SHA256 ok \(tag sw\), (\d+)-byte image$/);
    assert.equal(Number(auth[1]),test===p.provisioned ? 1048576 : 6291456);
    const steps=[...test.matchAll(/^ +(\d+) MiB decrypted$/gm)].map(m=>Number(m[1]));
    assert.deepEqual(steps, test===p.provisioned ? [] : test===p.interrupted ? [2] : [2,4,6]);
    assert.doesNotMatch(test,/decrypting on openssl/);
  }
  one(p.provisioned,/^installed current\.img: 1048576 bytes$/);
  one(p.provisioned,/^ +random keys, 0\.\.64-byte messages: 1000\/1000 device CMAC == OpenSSL CMAC \(0 errors\)$/);
  one(p.provisioned,/^selftest PASS$/);
  assert.equal(sha(p.provisioned,'current'),old);
  assert.match(p.interrupted,/2 MiB decrypted[\s\S]+install failed \(I\/O\), current\.img\.part removed/);
  assert.doesNotMatch(p.interrupted,/^installed /m);
  assert.equal(sha(p.interrupted,'current'),old);
  for(const test of [p.provisioned,p.interrupted,p.switched]) one(test,/^No temporary image$/);

  const devices = ['A','B','A2'].map(n=>snapshot(p.switched,n));
  const checked = text.includes('startup AES-CBC:');
  if (requireStartup) assert(checked, 'Missing device startup checks');
  if (checked) {
    assert.equal((text.match(/^startup AES-CBC:/gm)||[]).length,5);
    for (const name of ['A','B','A2','BOTH','B2']) {
      const snap = one(text, new RegExp('^SNAP '+name+'\\n([\\s\\S]*?)^END SNAP$'))[1];
      one(snap,/^startup AES-CBC: PASS \(6 requests, 192 bytes\)$/);
    }
  }
  const [a,b,a2] = devices;
  const id = d=>[d.address,d.irq];
  assert.notEqual(a.address,b.address);
  assert.notEqual(a.irq,b.irq);
  assert.deepEqual(id(a),id(a2));
  assert.deepEqual(devices.map(d=>d.sessions),[1,1,0]);
  for (const d of devices) {
    assert(d.bytes>0 && d.bytes%16===0 && d.requests>0);
    assert(d.requests*16<=d.bytes && d.bytes<=d.requests*65536,'Impossible request size');
  }
  assert.equal(devices.reduce((n,d)=>n+d.bytes,0),body,'Device counts do not account for the ciphertext');
  assert.match(p.switched,/Installer pid=\d+\nSNAP A\n[\s\S]*STOP vcrypto-pair: index=0 [^\n]+\nSNAP B\n[\s\S]*STOP vcrypto-pair: index=1 [^\n]+\n[\s\S]*installed current\.img: 6291456 bytes\nSNAP A2\n/);
  assert.equal(sha(p.switched,'current'),source);
  const starts=[...p.after.matchAll(/^vcrypto-pair: index=(\d+) pid=(\d+)$/gm)];
  const stops=[...text.matchAll(/^STOP vcrypto-pair: index=(\d+) pid=(\d+)$/gm)];
  assert.deepEqual(starts.map(m=>m[1]),['0','1','0','1']);
  assert.equal(new Set(starts.map(m=>m[2])).size,4);
  assert.deepEqual(stops.map(m=>m.slice(1)),starts.slice(0,3).map(m=>m.slice(1)));
  assert.deepEqual([...p.after.matchAll(/^vcrypto-supervise: devc-vcrypto exited \(status 137\), restart #(\d+)$/gm)].map(m=>m[1]),['1','2','3']);

  const both = snapshot(p.concurrent,'BOTH'),final=snapshot(p.concurrent,'B2');
  assert.deepEqual(id(both),id(a));
  assert.deepEqual(id(final),id(b));
  assert(both.sessions===2 && final.sessions===0 && final.bytes>0 && final.requests>0);
  one(p.concurrent,/^round trip provider: vcrypto \(tag hw\)$/);
  const clients = one(p.concurrent,/^Clients installer=(\d+) roundtrip=(\d+)$/);
  assert.notEqual(clients[1],clients[2]);
  one(p.concurrent,/^250 round trips, 0 failed$/);
  one(p.concurrent,/^installed concurrent\.img: 6291456 bytes$/);
  assert.equal(sha(p.concurrent,'concurrent'),source);
  for(const sample of [p.before,p.after]) {
    one(sample,/^\[PASS\] P1 client at priority 30: measured driver thread priority 30: requests ok=y, sent at 30, driver thread ran at 30$/);
    one(sample,/^\[PASS\] P2 client at priority 7: measured driver thread priority 7: requests ok=y, sent at 7, driver thread ran at 7$/);
    one(sample,/^summary: 2 pass, 0 fail$/);
  }
  const clean=snapshot(p.cleanup,'CLEAN');
  assert.deepEqual(id(clean),id(a));
  assert.deepEqual([clean.sessions,clean.requests,clean.bytes],[0,0,0]);
  return {source,old,body,devices,roundTrips:250,checked};
}
function negativeTests(log) {
  const edits=[
    [/^provider policy: refused .+aes-128.+$/m,''],
    [/^No output$/m,''],
    [/^SNAP B\n[\s\S]*?^END SNAP$/m,''],
    [/^bytes +: [1-9]\d*$/m,'bytes : 1'],
    [/^sessions open +: 1$/m,'sessions open : 0'],
    [/^errors +: 0$/m,'errors : 1'],
    [/^([a-f0-9]{64}) +current\.img$/m,'0'.repeat(64)+'  current.img'],
    [/^250 round trips, 0 failed$/m,'250 round trips, 1 failed'],
    [/^vcrypto-pair: index=1 .+$/m,''],
    [/^STOP vcrypto-pair: index=0 .+$/m,''],
    [/^summary: 2 pass, 0 fail$/m,''],
    [/^round trip provider: .+$/m,''],
    [/^SNAP CLEAN$/m,''],
    [/^sessions open +: 2$/m,'sessions open : 1'],
    [/^requests +: [1-9]\d*$/m,'requests : 1'],
    [/^selftest PASS$/m,'selftest PASS\nselftest FAILED'],
    [/^250 round trips, 0 failed$/m,'250 round trips, 0 failed\n250 round trips, 1 failed'],
    [/requests ok=y/,'requests ok=n'],
    [/^ +4 MiB decrypted$/gm,''],
    [/6291456-byte image/g,'12-byte image'],
    [/^PAIR COMPLETE$/m,'']
  ];
  const {devices,checked} = check(log);
  if (checked) edits.push(
    [/^startup AES-CBC: .*$/m,''],
    [/^startup AES-CBC: .*$/gm,''],
    [/^startup AES-CBC: PASS/m,'startup AES-CBC: disabled'],
    [/6 requests, 192 bytes/,'5 requests, 160 bytes']
  );
  for (const [pattern,replacement] of edits) {
    const changed=log.replace(pattern,replacement);
    assert.notEqual(changed,log);
    assert.throws(()=>check(changed,checked),assert.AssertionError);
  }
  const addresses = devices.map(d=>d.address);
  assert.throws(()=>check(log.replaceAll(addresses[1],addresses[0])),assert.AssertionError);
  return edits.length+1;
}
module.exports={check,negativeTests};
if(require.main===module){
  const logs=process.argv.slice(2);
  const strict = logs[0] === '--checked';
  if (strict) logs.shift();
  if(!logs.length)logs.push(path.join(__dirname,strict?'../evidence/checked-pair.log':'../evidence/pair-run.log'));
  for(const f of logs){
    const text=fs.readFileSync(f,'utf8').replace(/\r/g,'');
    const r=check(text,strict || path.basename(f)==='checked-pair.log');
    if (r.checked) console.log('PASS startup AES-CBC in all five snapshots');
    console.log(path.basename(f),r.devices.map(d=>d.address+' / IRQ '+d.irq+' / '+d.bytes+' B').join(' -> '));
    console.log('PASS',r.body,'ciphertext bytes, matching SHA-256, recovery, strict provider and priority checks,',r.roundTrips,'round trips');
    console.log(negativeTests(text),'inconsistent records rejected. This tests the transcript only.');
  }
}
