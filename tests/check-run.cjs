/* SPDX-License-Identifier: Apache-2.0
 * Host acceptance test for one complete scripts/demo-ecu.sh run per log.
 * New counts and positions are fine. Missing evidence is a failed acceptance test.
 * node check-run.cjs [--frames 300] run1.log [run2.log ...]
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
function checkRun(input,expected=300){
  assert(Number.isSafeInteger(expected)&&expected>0&&expected<=4096,'invalid expected count');
  const log=input.replace(/\x1b\[[\d;]*m/g,'').replace(/\r/g,'');
  const count=(r,s=log)=>Array.from(s.matchAll(r)).length;
  function one(re){
    const hits=Array.from(log.matchAll(re));assert.equal(hits.length,1,'expected one line for '+re.source);
    return hits[0];
  }
  const provider=one(/^AES-CMAC composed from AES-CBC on vcrypto \(tag hw\)$/gm).index;
  assert.equal(count(/^AES-CMAC composed from/gm),1,'unexpected CMAC provider');
  assert.equal(count(/^ +RFC 4493 /gm),5,'incomplete RFC 4493 results');
  one(/^ +RFC 4493 subkey K1 +[a-f0-9]{32} +ok$/gm);
  for(let i=1;i<=4;i++)one(new RegExp('^ +RFC 4493 example '+i+' +len +\\d+ +[a-f0-9]{32} +ok$','gm'));
  const oracle=one(/^ +random keys, 0\.\.64-byte messages: 1000\/1000 device CMAC == OpenSSL CMAC \(0 errors\)$/gm).index;
  assert.equal(count(/^ +random keys,/gm),1,'ambiguous CMAC comparison');
  const passed=one(/^selftest PASS$/gm).index;
  assert.equal(count(/^selftest\b/gm),1,'ambiguous selftest status');
  assert(!/\bFAILED\b|\[FAIL\]/.test(log),'failed test in log');
  const receiver=one(/^receiver ECU: verifying on vcrypto \(tag hw\), udp port \d+$/gm).index;
  assert.equal(count(/^receiver ECU:/gm),1,'expected one receiver');
  // Old runs logged the failed read. Current runs check permissions without
  // printing the file, including on an incorrectly provisioned guest.
  const permissions=one(/^(?:cat: ecu\.key: Permission denied|Permission denied: ecu\.key is not readable by uid 200)$/gm).index;
  const faultB=one(/^>>> ECU B: slay -s SEGV devc-vcrypto/gm).index;
  const restartB=one(/^vcrypto-supervise: devc-vcrypto exited \(status 139\), restart #1$/gm).index;
  const faultA=one(/^>>> ECU A: slay -s KILL devc-vcrypto/gm).index;
  const restartA=one(/^vcrypto-supervise: devc-vcrypto exited \(status 137\), restart #1$/gm).index;
  assert.equal(count(/^vcrypto-supervise: /gm),2,'unexpected supervisor output');
  const restarts=['A','B'].map(name=>one(new RegExp('^ECU '+name+': driver restarts in this run: 1, running now as pid [1-9]\\d*$','gm')).index);
  assert.equal(count(/^ECU [AB]: driver restarts/gm),2,'ambiguous restart totals');
  const stop=one(/^>>> ECU B: driver stopped .+$/gm).index;
  const start=one(/^>>> ECU B: driver started again$/gm).index;
  const summary=one(/^---- receiver ----$/gm).index;
  const score=one(/^---- score .+$/gm).index;
  const order=[provider,oracle,passed,receiver,permissions,faultB,restartB,faultA,restartA,stop,start,summary,score,...restarts];
  assert(order.every((x,i)=>!i||x>order[i-1]),'unexpected event order');
  const outage=log.slice(stop,start),after=log.slice(start,summary);
  assert(/^RX .+ ACCEPT /m.test(log.slice(receiver,faultB)),'no pre-fault acceptance');
  assert(/^RX .+ DROP +crypto device unavailable/m.test(outage),'no drop observed while driver was stopped');
  assert(/^RX .+ ACCEPT /m.test(after),'no accepted frame after restart');
  for(const pattern of ['forged frame,','250 km/h with','a recorded frame','the first recorded frame','forged frame while']){
    one(new RegExp('^>>> attack: '+pattern,'gm'));
  }
  assert.equal(count(/^>>> attack: /gm),5,'unexpected attack count');
  assert(/^>>> attack: forged frame while /m.test(outage),'missing outage test');
  const numbers=re=>one(re).slice(1).map(Number);
  const [tx,miss]=numbers(/^sender: (\d+) frames sent, (\d+) not sent$/gm);
  const [sent,seen]=numbers(/^frames sent by ECU A +: (\d+), received: (\d+)$/gm);
  assert.deepEqual([tx,miss,sent,seen],[expected,0,expected,expected],'sender or receiver coverage');
  const [rx]=numbers(/^frames received *: (\d+)$/gm);
  const [accepted,total]=numbers(/^genuine frames accepted +: (\d+) \/ (\d+)$/gm);
  const [dropped]=numbers(/^genuine frames dropped +: (\d+) +\(/gm);
  const [rejected,tests]=numbers(/^attack frames rejected +: (\d+) \/ (\d+)$/gm);
  const [wrong]=numbers(/^wrong verdicts +: (\d+)$/gm);
  const [a,r,mac,replay,bad,unknown,d]=numbers(/^accepted (\d+), rejected (\d+) \(bad MAC (\d+), replay (\d+), malformed (\d+), unknown id (\d+)\), dropped (\d+)$/gm);
  assert.deepEqual([rx,total,accepted+dropped,rejected,tests,wrong],[expected+5,expected,expected,5,5,0],'incomplete or incorrect score');
  assert.deepEqual([a,r,mac,replay,bad,unknown,d],[accepted,5,4,1,0,0,dropped],'receiver and scorer disagree');
  assert(dropped>=1&&accepted>=2,'outage or recovery missing');
  assert.equal(count(/^RX .+ REJECT bad MAC$/gm),4);
  assert.equal(count(/^RX .+ REJECT replay /gm),1);
  assert.equal(count(/^RX .+ REJECT\b/gm),rejected,'unexpected rejection');
  assert.equal(count(/^RX .+ DROP /gm),dropped);
  assert.equal(count(/^RX .+ DROP +crypto device unavailable, not accepted$/gm,outage),dropped,'drop outside outage');
  assert.equal(count(/^RX /gm),count(/^RX /gm,log.slice(receiver,summary)),'RX outside receiver log');
  // The recorder samples accepted frames but always prints rejections and drops.
  const accepts=Array.from(log.matchAll(/^RX .+ ACCEPT +\((\d+) accepted\)$/gm),m=>Number(m[1]));
  assert.equal(count(/^RX /gm),accepts.length+rejected+dropped,'unexpected receiver event');
  assert(accepts.every((n,i)=>n>0&&n<=accepted&&(!i||n>accepts[i-1])),'inconsistent accepted frame sequence');
  return {expected,accepted,dropped,rejected,wrong};
}
function negatives(text,n){
 const edits=[
  [/^frames received .+$/m,''],[/^attack frames rejected.+$/m,'attack frames rejected : 0 / 0'],
  [/^wrong verdicts.+$/m,'wrong verdicts : 1'],[/^>>> ECU B: driver started again.*$/m,''],
  [/^RX .+ DROP .+$/m,''],[/^RX .+ REJECT replay.+$/m,''],
  [/^ECU A: driver restarts.+$/m,''],[/^frames sent by ECU A.+$/m,'frames sent by ECU A : 300, received: 0'],
  [/^RX .+ ACCEPT .+$/gm,''],[/^---- receiver ----[\s\S]+$/m,''],
  [/1000\/1000/,'0/1000'],[/^selftest PASS$/m,'$&\nselftest FAILED'],
  [/^vcrypto-supervise: .+$/gm,''],[/^vcrypto-supervise: .+139.+$/m,''],
  [/^RX .+ REJECT bad MAC$/m,'$&\nRX  (24 bytes) fv=0 REJECT malformed'],
  [/^ +RFC 4493 example 3.+$/m,''],[/^>>> attack: a recorded frame.+$/m,'$&\n>>> attack: extra'],
  [/^ECU A: driver restarts in this run: 1/m,'ECU A: driver restarts in this run: 2'],
  [/^.*Permission denied.*$/m,''],
  [/^RX .+ ACCEPT +\(\d+ accepted\)$/m,'$&\n$&']
 ];
 const clean=text.replace(/\x1b\[[\d;]*m/g,'').replace(/\r/g,'');
 for(const [re,s] of edits){const changed=clean.replace(re,s);assert.notEqual(changed,clean);assert.throws(()=>checkRun(changed,n),assert.AssertionError)}
 return edits.length
}
if(require.main===module){
 const opts=process.argv.slice(2);
 let n=300;
 if(opts[0]==='--frames'){n=Number(opts[1]);opts.splice(0,2)}
 if(!opts.length){
  console.error('Usage: node tests/check-run.cjs [--frames 300] complete-run.log [...]');
  process.exit(2)
 }
 for(const file of opts){
  const input=fs.readFileSync(file,'utf8');
  console.log('PASS',path.basename(file),checkRun(input,n));
  console.log('Negative controls rejected:',negatives(input,n))
 }
}
module.exports={checkRun};
