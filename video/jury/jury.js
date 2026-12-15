// SPDX-License-Identifier: Apache-2.0
// The jury cut of devc-vcrypto: 2:36, 1920x1080, 30 fps, H.264 MP4, no sound. See video/jury/README.md.
//   node video/jury/jury.js still 0.5 2.7 13.6     -> video/out/jury/stills/<tag>/still-<t>.png
//   node video/jury/jury.js render                 -> video/out/jury/vcrypto-jury-v<N>.mp4 (next free N)
//   node video/jury/jury.js verify <file.mp4>      -> frames, review sheet and checks of the encoded file
//   node video/jury/jury.js thumb                  -> video/out/jury/thumbnail-v<N>.png (1280x720, next free N)
//   node video/jury/jury.js texts                  -> VOICEOVER.md, VOICEOVER.srt, shots.json
// Every line and number in the film is read from the evidence files here, after the project's
// own checkers have passed on them, and every line number and recording time the edit relies
// on is found by searching, then compared with the edit plan. The build stops on a mismatch.
// Needs Node.js 20+ and Google Chrome. Nothing else.
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os');
const { spawn, spawnSync } = require('child_process');
const DIR = __dirname, ROOT = path.join(DIR, '..', '..'), OUT = path.join(ROOT, 'video', 'out', 'jury');
const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const rel = f => path.relative(ROOT, f).replace(/\\/g, '/');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const sha = f => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, f))).digest('hex');
fs.mkdirSync(OUT, { recursive: true });
const fail = m => { throw Error(m); };

// ---------------------------------------------------------------- evidence ----
const EVIDENCE = ['evidence/live-run.cast', 'evidence/live-run.log', 'evidence/resilience-recheck.log', 'docs/DEVPOST.md', 'tools/vcota2.c'];
function checkers() {
  // the project's own checkers, as a reviewer runs them, before anything is read
  const out = [];
  for (const args of [['tests/check-live.cjs'], ['tests/check-resilience.cjs', 'evidence/resilience-recheck.log']]) {
    const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8' });
    const last = (r.stdout.trim().split('\n').filter(l => /PASS|rejected/.test(l)).pop() || '').slice(0, 160);
    out.push({ command: 'node ' + args.join(' '), exit: r.status, last });
    if (r.status !== 0) fail(`${args.join(' ')} failed:\n${r.stdout}\n${r.stderr}`);
  }
  return out;
}

function arm() {
  const L = read('evidence/resilience-recheck.log').replace(/\r/g, '').replace(/\n$/, '').split('\n');
  require(path.join(ROOT, 'tests', 'check-resilience.cjs')).check(L.join('\n'));
  const find = (re, from = 1) => { for (let i = from - 1; i < L.length; i++) if (re.test(L[i])) return i + 1; fail('not in evidence/resilience-recheck.log: ' + re); };
  const want = {};                       // line number in the edit plan -> pattern found by search
  const at = (n, re, from) => { const k = find(re, from); if (k !== n) fail(`evidence/resilience-recheck.log: ${re} is on line ${k}, the edit expects ${n}`); want[n] = L[n - 1]; return L[n - 1]; };
  at(1, /^QNX .+ 8\.0\.0 .+ QEMU_virt aarch64le$/);
  at(2, /^CASE prepare$/); at(3, /^wrote demo\.keys /);
  const oldHash = at(4, /^[0-9a-f]{64} {2}current\.img$/).slice(0, 64);
  const srcHash = at(5, /^[0-9a-f]{64} {2}source\.img$/).slice(0, 64);
  at(6, /^SEALED2 bytes=4194304$/);
  at(20, /^CASE identical-error$/);
  at(21, /^PAIR pid=\d+ bus=1 A=0x[0-9a-f]+ B=0x[0-9a-f]+$/, 20);
  at(22, /^REFUSE chunk=2 digest mismatch$/);
  at(23, /^vcota2: install aborted before publication$/, 20);
  at(24, /^[0-9a-f]{64} {2}current\.img$/, 20);
  at(115, /^CASE stress$/);
  const client = at(116, /^CLIENT pid=\d+$/).match(/pid=(\d+)/)[1];
  if (at(117, /^PAIR pid=\d+ /, 115).match(/pid=(\d+)/)[1] !== client) fail('PAIR pid differs from CLIENT pid');
  at(118, /^RECOVER lane=\/dev\/vcrypto-a chunk=2 us=\d+$/);
  at(218, /^ISOLATE lane=B chunk=105 reference=verified$/);
  at(219, /^REPAIR lane=A chunk=105 bytes=32768$/);
  const verified = at(220, /^VERIFIED pid=\d+ chunks=129 dual=105 recoveries=100 repairs=1$/);
  if (verified.match(/pid=(\d+)/)[1] !== client) fail('VERIFIED pid differs from CLIENT pid');
  at(221, /^INSTALLED2 readback=verified bytes=4194304$/, 220);
  at(222, /^LAB lost pid=\d+ completed=2 replied=1$/);
  at(322, /^LAB flip request=105 status=0$/);
  let last = 0; for (let i = 0; i < L.length; i++) if (/^[0-9a-f]{64} {2}current\.img$/.test(L[i])) last = i + 1;
  if (last !== 337) fail('the last current.img digest is on line ' + last + ', the edit expects 337');
  want[337] = L[336];
  // recoveries and the lost replies, parsed one by one
  const recover = [], lost = [];
  for (let n = 118; n <= 217; n++) { const m = L[n - 1].match(/^RECOVER lane=\/dev\/vcrypto-a chunk=(\d+) us=(\d+)$/) || fail('line ' + n + ' is not a RECOVER line'); recover.push({ line: n, chunk: +m[1], us: +m[2] }); }
  for (let n = 222; n <= 321; n++) { const m = L[n - 1].match(/^LAB lost pid=(\d+) completed=2 replied=1$/) || fail('line ' + n + ' is not a LAB lost line'); lost.push({ line: n, pid: m[1] }); }
  if (L[217] !== want[218]) fail('RECOVER lines do not end on line 217');
  if (recover.length !== 100 || recover.some((r, i) => r.chunk !== i + 2)) fail('RECOVER: expected chunks 2..101');
  const pids = new Set(lost.map(x => x.pid));
  if (lost.length !== 100 || pids.size !== 100) fail('LAB lost: expected 100 different driver PIDs');
  if (pids.has(client)) fail('the installer PID is among the driver PIDs');
  // the digests, compared character by character
  const cmp = (a, b) => { let same = 0; for (let i = 0; i < 64; i++) same += a[i] === b[i]; return same; };
  const installedHash = L[336].slice(0, 64), afterRefusal = L[23].slice(0, 64);
  const digests = {
    sourceVsInstalled: cmp(srcHash, installedHash),    // must be 64
    oldVsAfterRefusal: cmp(oldHash, afterRefusal),     // must be 64
    oldVsSource: cmp(oldHash, srcHash),
  };
  if (digests.sourceVsInstalled !== 64 || digests.oldVsAfterRefusal !== 64 || oldHash === srcHash) fail('digest comparison failed: ' + JSON.stringify(digests));
  for (let n = 319; n <= 321; n++) want[n] = L[n - 1];
  want[119] = L[118]; want[216] = L[215]; want[217] = L[216]; want[223] = L[222];
  return { lines: want, client, recover, lostPids: lost.map(x => x.pid), digests, total: L.length };
}

function live() {
  const { checkLog, checkCast } = require(path.join(ROOT, 'tests', 'check-live.cjs'));
  const castText = read('evidence/live-run.cast'), log = checkLog(read('evidence/live-run.log'));
  const rec = checkCast(castText, log);
  const { Term, parseCast } = require(path.join(ROOT, 'video', 'term.js'));
  const cast = parseCast(castText);
  // The first time a screen state is reached after `from` (recording seconds).
  function when(from, test, what) {
    const t = new Term(cast.cols, cast.rows);
    for (const [ts, s] of cast.events) { t.feed(s); if (ts >= from && test(t)) return ts; }
    fail('never on the screen: ' + what);
  }
  const row0 = t => t.line(0), screen = t => t.text();
  const A = {}, plan = {};
  // passage 1: recording 61..79 s -> film 0..18; passage 2: recording 7..57 s -> film 18..68
  const P1 = { from: 61, to: 79, film: 0 }, P2 = { from: 7, to: 57, film: 18 };
  const f1 = ts => +(ts - P1.from + P1.film).toFixed(4), f2 = ts => +(ts - P2.from + P2.film).toFixed(4);
  A.down1 = when(P1.from, t => /DRIVER DOWN/.test(row0(t)), 'first DRIVER DOWN');
  A.back1 = when(A.down1, t => /pid \d+ · up/.test(row0(t)), 'driver back after the first crash');
  A.down2 = when(A.back1, t => /DRIVER DOWN/.test(row0(t)), 'second DRIVER DOWN');
  A.back2 = when(A.down2, t => /pid \d+ · up/.test(row0(t)), 'driver back after the second crash');
  A.results = when(A.back2, t => /360 round trips, 0 failed/.test(screen(t)) && /vcdevcr loop: 1 checks, 0 failed: PASS/.test(screen(t)), 'both client results');
  A.supervisor = when(A.results, t => /restart #2/.test(screen(t)), 'the supervisor log');
  A.segv = when(P1.from, t => /\$ slay -s SEGV devc-vcrypto/.test(screen(t)), 'slay -s SEGV');
  A.kill = when(P1.from, t => /\$ slay -s KILL devc-vcrypto/.test(screen(t)), 'slay -s KILL');
  A.pidin = when(P2.from, t => /^ *\d+ devc-vcrypto +100 +1 /m.test(screen(t)), 'pidin output');
  A.ability = when(P2.from, t => /interrupt +RNL-/.test(screen(t)), 'the interrupt ability');
  A.kat = when(A.ability, t => /\[PASS\] F\.2\.5/.test(screen(t)), 'the KAT lines');
  A.act2 = when(P2.from, t => /=== 2\. /.test(screen(t)), 'act 2');
  A.cross = when(A.act2, t => /cross-check: 0\/450 requests failed/.test(screen(t)), 'cross-check');
  A.devcr = when(A.act2, t => /vcdevcr all: 16 checks, 0 failed: PASS/.test(screen(t)), 'vcdevcr all');
  A.openssl = when(A.act2, t => /\$ openssl enc -engine devcrypto/.test(screen(t)), 'the openssl command');
  A.opensslOut = when(A.openssl, t => /3 MiB encrypted in 769 device requests: identical to OpenSSL in software/.test(screen(t)), 'the openssl result');
  A.act3 = when(A.opensslOut, t => /=== 3\. /.test(screen(t)), 'act 3');
  A.prio50 = when(A.act3, t => /50→50/.test(screen(t)), 'the 50→50 row');
  A.vcadv = when(A.prio50, t => /\[PASS\] P2 client at priority 7: measured driver thread priority 7/.test(screen(t)), 'vcadv prio');
  for (const k of ['down1', 'back1', 'down2', 'back2', 'results', 'supervisor', 'segv', 'kill']) plan[k] = f1(A[k]);
  for (const k of ['pidin', 'ability', 'kat', 'act2', 'cross', 'devcr', 'openssl', 'opensslOut', 'act3', 'prio50', 'vcadv']) plan[k] = f2(A[k]);
  // the times the edit plan was written for (film seconds); a different recording must be re-cut
  const expect = { down1: 2.42, back1: 3.05, down2: 6.62, back2: 7.07, results: 12.31, supervisor: 14.52, opensslOut: 45.66, act2: 29.5, act3: 50.75, prio50: 52.97, vcadv: 64.07 };
  for (const [k, v] of Object.entries(expect)) if (Math.abs(plan[k] - v) > 0.06) fail(`${k} is at film ${plan[k]} s, the edit expects ${v} s`);
  if (plan.openssl < 42.5 || plan.openssl > 43.5) fail('the openssl command is at film ' + plan.openssl);
  for (const k of ['down1', 'back1', 'down2', 'back2', 'results', 'supervisor']) if (A[k] > P1.to) fail(k + ' is after the end of passage 1');
  for (const k of ['pidin', 'ability', 'act2', 'openssl', 'opensslOut', 'act3', 'prio50', 'vcadv']) if (A[k] > P2.to) fail(k + ' is after the end of passage 2');
  if (P2.to > P1.from) fail('the two passages overlap');
  return { cols: cast.cols, rows: cast.rows, P1, P2, rec: A, film: plan, driverPids: rec.pids, restartGapsMs: rec.gaps, events: cast.events.length };
}

function repo() {
  const m = read('docs/DEVPOST.md').match(/https:\/\/(github\.com\/[\w.-]+\/[\w.-]+)\/blob\//) || fail('no repository address in docs/DEVPOST.md');
  return m[1];
}

// The closing shot: the reviewer's command, run here for real, with the time of every output.
function hostCheck() {
  return new Promise(resolve => {
    const args = ['tests/check-resilience.cjs', 'evidence/resilience-recheck.log'];
    const t0 = process.hrtime.bigint(), ms = () => Number(process.hrtime.bigint() - t0) / 1e6;
    const p = spawn(process.execPath, args, { cwd: ROOT });
    const events = [];
    p.stdout.on('data', d => events.push({ ms: +ms().toFixed(1), fd: 'stdout', text: d.toString() }));
    p.stderr.on('data', d => events.push({ ms: +ms().toFixed(1), fd: 'stderr', text: d.toString() }));
    p.on('close', (code, signal) => resolve({
      command: 'node ' + args.join(' '), cwd: 'repository root', node: process.version, platform: `${process.platform} ${process.arch}`,
      ranAt: new Date().toISOString(), events, exit: { code, signal, ms: +ms().toFixed(1) },
    }));
  });
}

async function facts() {
  const run = { checkers: checkers(), arm: arm(), live: live(), repo: repo() };
  run.host = await hostCheck();
  if (run.host.exit.code !== 0 || !/^PASS /.test(run.host.events.filter(e => e.fd === 'stdout').map(e => e.text).join(''))) fail('the host check did not pass');
  run.files = Object.fromEntries(EVIDENCE.map(f => [f, sha(f)]));
  fs.writeFileSync(path.join(OUT, 'host-check.json'), JSON.stringify(run.host, null, 2) + '\n');
  return run;
}

// ----------------------------------------------------------------- texts ----
const CUES = require('./cues.js');
const ts = (s, sep) => { const ms = Math.round(s * 1000); const h = Math.floor(ms / 3600000), m = Math.floor(ms / 60000) % 60, x = Math.floor(ms / 1000) % 60;
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(x).padStart(2, '0')}${sep}${String(ms % 1000).padStart(3, '0')}`; };
const mmss = s => `${String(Math.floor(s / 60)).padStart(2, '0')}:${(s % 60).toFixed(2).padStart(5, '0')}`;
function writeTexts(shots) {
  for (let i = 0; i < CUES.length; i++) {
    const c = CUES[i];
    if (!(c.to > c.from) || (i && c.from < CUES[i - 1].to)) fail('cue ' + c.n + ' overlaps or is empty');
  }
  if (156 - CUES[CUES.length - 1].to < 2.45 - 1e-9) fail('the last 2.45 s must stay free');
  const srt = CUES.map(c => `${c.n}\n${ts(c.from, ',')} --> ${ts(c.to, ',')}\n${c.text.split('|').join('\n')}\n`).join('\n');
  fs.writeFileSync(path.join(OUT, 'VOICEOVER.srt'), srt.replace(/\n/g, '\r\n'));
  const words = CUES.reduce((a, c) => a + c.text.replace(/\|/g, ' ').split(/\s+/).length, 0);
  const shotAt = t => (shots || []).find(s => t >= s.in && t < s.out);
  let md = `# devc-vcrypto · jury cut · voice-over\n\n`;
  md += `Film: \`vcrypto-jury.mp4\`, 2:36.000, no sound track. ${CUES.length} cues, ${words} words; written for about 121 words a minute with short natural pauses. `;
  md += `Times are from the first frame (mm:ss.hh). Start each line at its time; the picture is cut to these times. The last 2.45 s stay silent.\n\n`;
  md += `\`VOICEOVER.srt\` holds the same lines as optional captions; they are not burned into the picture.\n\n`;
  md += `| # | From | To | Line | On screen |\n|---|---|---|---|---|\n`;
  for (const c of CUES) { const s = shotAt(c.from + 0.01); md += `| ${c.n} | ${mmss(c.from)} | ${mmss(c.to)} | ${c.text.replace(/\|/g, ' ')} | ${s ? s.what.replace(/\|/g, '/') : ''} |\n`; }
  md += `\n## Reading notes\n\n- "QNX Eight" is QNX OS 8.0. "Mebibytes" (MiB) is what the screen shows.\n- "Chunk one oh five" is chunk 105.\n`;
  md += `- Line 2: the driver was sent SIGSEGV with \`slay\`; "crashed" means that signal, not a bug.\n- Nothing in the voice is a timing or speed claim; the restart gaps on screen are one measured run.\n`;
  md += `\n## Where each statement comes from\n\n`;
  md += `| Cue | Source |\n|---|---|\n`;
  const src = [
    [1, 6, '`evidence/live-run.cast` 61–79 s (the dashboard title, the events list, the `slay` lines, the client results, `sup.log`); checked by `tests/check-live.cjs`'],
    [7, 8, '`evidence/live-run.cast` 7–18 s: `pidin` shows uid 100 and the one ability left (`interrupt RNL-`); `driver/main.c` drop_privileges()'],
    [9, 13, '`evidence/live-run.cast` 18–39 s, act 2 of `evidence/live-run.log`; `docs/DEVCRYPTO.md`'],
    [14, 17, '`evidence/live-run.cast` 39–57 s: the `PRIO c→d` column and `vcadv prio` (P1 at 30, P2 at 7)'],
    [18, 21, '`evidence/resilience-recheck.log` lines 1, 4–6, 115–117 (QEMU_virt aarch64le, 4,194,304 bytes, two devices A and B)'],
    [22, 23, 'lines 118–217 (100 RECOVER lines, chunks 2–101) and 222–321 (100 different driver PIDs, completed=2 replied=1)'],
    [24, 26, 'line 322 `LAB flip request=105 status=0`; `docs/RESILIENCE.md` (the wrapper flips one bit after B completes the request)'],
    [27, 29, 'lines 218–219; `tools/vcota2.c` restore_dual(): software reference against the authenticated chunk digest, isolate, fresh reply'],
    [30, 32, 'lines 116 and 220 (same PID), 221 (readback=verified), 5 and 337 (equal SHA-256, compared digit by digit when the film is built)'],
    [33, 36, 'lines 20–24 and 4 (separate case identical-error: refused, old digest unchanged)'],
    [37, 37, '`node tests/check-resilience.cjs evidence/resilience-recheck.log`, run on the host when the film was built (`host-check.json`)'],
  ];
  for (const [a, b, s] of src) md += `| ${a === b ? a : a + '–' + b} | ${s} |\n`;
  fs.writeFileSync(path.join(OUT, 'VOICEOVER.md'), md);
}

// ----------------------------------------------------------------- server ----
const MODE = process.argv[2] || 'still';
const ARGS = process.argv.slice(3);
const TAG = process.env.JURY_TAG || 'r1';
let DATA = null, SHOTS = null, chrome = null, uploads = [];
const pages = {
  '/jury.html': [path.join(DIR, 'jury.html'), 'text/html; charset=utf-8'],
  '/verify.html': [path.join(DIR, 'verify.html'), 'text/html; charset=utf-8'],
  '/term.js': [path.join(ROOT, 'video', 'term.js'), 'text/javascript'],
  '/mp4.js': [path.join(DIR, 'mp4.js'), 'text/javascript'],
  '/cues.js': [path.join(DIR, 'cues.js'), 'text/javascript'],
  '/cast': [path.join(ROOT, 'evidence', 'live-run.cast'), 'text/plain; charset=utf-8'],
};
function nextFree(base, ext) { for (let n = 1; ; n++) { const f = path.join(OUT, `${base}-v${n}${ext}`); if (!fs.existsSync(f)) return f; } }
const allowed = n => /^[\w.\-\/]+$/.test(n) && !n.includes('..');
let renderTarget = null, mediaFile = null;
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const body = () => new Promise(r => { const c = []; req.on('data', d => c.push(d)); req.on('end', () => r(Buffer.concat(c))); });
  if (u.pathname === '/data.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify(DATA)); }
  if (u.pathname === '/log') return body().then(b => { console.log('[page] ' + b); res.end(); if (/^FATAL/.test(b.toString())) done(1); });
  if (u.pathname === '/shots' && req.method === 'POST') return body().then(b => { SHOTS = JSON.parse(b.toString()); res.end('ok'); });
  if (u.pathname === '/upload' && req.method === 'POST') {
    const name = u.searchParams.get('name') || '';
    if (!(name === '@render' && renderTarget) && !allowed(name)) { res.writeHead(400); return res.end(); }
    return body().then(b => {
      const f = name === '@render' ? renderTarget : path.join(OUT, name);
      fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, b); uploads.push(f);
      console.log(`wrote ${rel(f)} (${(b.length / 1e6).toFixed(2)} MB)`); res.end('ok');
    });
  }
  if (u.pathname === '/done') { res.end('ok'); return done(0); }
  if (u.pathname === '/media' && mediaFile) {                       // the one MP4 under test, with byte ranges for seeking
    const size = fs.statSync(mediaFile).size, m = /bytes=(\d+)-(\d*)/.exec(req.headers.range || '');
    if (m) { const a = +m[1], b = m[2] ? +m[2] : size - 1;
      res.writeHead(206, { 'content-type': 'video/mp4', 'content-range': `bytes ${a}-${b}/${size}`, 'accept-ranges': 'bytes', 'content-length': b - a + 1 });
      return fs.createReadStream(mediaFile, { start: a, end: b }).pipe(res); }
    res.writeHead(200, { 'content-type': 'video/mp4', 'content-length': size, 'accept-ranges': 'bytes' }); return fs.createReadStream(mediaFile).pipe(res);
  }
  const f = pages[u.pathname];
  if (!f) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'content-type': f[1], 'cache-control': 'no-store' }); fs.createReadStream(f[0]).pipe(res);
});
function done(code) {
  try { chrome && chrome.kill(); } catch (e) {}
  if (code === 0 && SHOTS && DATA) {
    fs.writeFileSync(path.join(OUT, 'shots.json'), JSON.stringify({ film: { width: 1920, height: 1080, fps: 30, frames: 4680, seconds: 156 },
      evidence: DATA.files, checkers: DATA.checkers, recording: { cast: 'evidence/live-run.cast', passages: [DATA.live.P1, DATA.live.P2], events: DATA.live.film },
      shots: SHOTS }, null, 2) + '\n');
    writeTexts(SHOTS);
    console.log('wrote video/out/jury/shots.json, VOICEOVER.md, VOICEOVER.srt');
  }
  server.close(); setTimeout(() => process.exit(code), 300);
}
function launch(url, size) {
  const args = ['--headless=new', '--hide-scrollbars', '--mute-audio', '--no-first-run', '--disable-background-timer-throttling',
    '--disable-renderer-backgrounding', '--disable-backgrounding-occluded-windows', '--autoplay-policy=no-user-gesture-required',
    `--user-data-dir=${path.join(os.tmpdir(), 'vcrypto-jury-chrome')}`, `--window-size=${size}`, '--remote-debugging-port=0', url];
  chrome = spawn(CHROME, args, { stdio: 'ignore' });
  chrome.on('exit', c => console.log('chrome exited ' + c));
}

(async () => {
  if (MODE === 'texts') { DATA = await facts(); writeTexts(fs.existsSync(path.join(OUT, 'shots.json')) ? JSON.parse(fs.readFileSync(path.join(OUT, 'shots.json'), 'utf8')).shots : null); console.log('wrote VOICEOVER.md, VOICEOVER.srt'); return; }
  if (MODE === 'verify') {
    mediaFile = path.resolve(ARGS[0] || fail('verify needs a file'));
    const info = require('./mp4.js').readMP4(new Uint8Array(fs.readFileSync(mediaFile)));
    const v = info.tracks.filter(t => t.handler === 'vide'), others = info.tracks.filter(t => t.handler !== 'vide');
    const t = v[0], frames = t.samples, secs = t.duration / t.timescale;
    const container = { file: rel(mediaFile), bytes: fs.statSync(mediaFile).size, topLevel: info.topLevel, brands: info.brands, tracks: info.tracks.map(x => x.handler),
      codec: t.codec, profile: t.profile, level: t.level, width: t.width, height: t.height, timescale: t.timescale, frames, seconds: secs,
      movieSeconds: info.movieDuration / info.movieTimescale, constantDelta: t.deltas.length === 1 ? t.deltas[0][1] : null, fps: t.deltas.length === 1 ? t.timescale / t.deltas[0][1] : null,
      keyframes: t.keys.length, firstKey: t.keys[0], maxKeyGap: Math.max(...t.keys.map((k, i) => (t.keys[i + 1] || frames + 1) - k)), ctts: t.ctts, editList: t.editList, audioTracks: others.length };
    console.log(JSON.stringify(container));
    const shotFile = path.join(OUT, 'shots.json'), cuts = fs.existsSync(shotFile) ? JSON.parse(fs.readFileSync(shotFile, 'utf8')).shots.map(s => s.in) : [];
    DATA = { container, cuts, name: path.basename(mediaFile, '.mp4'), times: (process.env.JURY_TIMES || '').split(',').filter(Boolean).map(Number) };
    server.listen(0, '127.0.0.1', () => launch(`http://127.0.0.1:${server.address().port}/verify.html`, '1920,1080'));
    return;
  }
  DATA = await facts();
  if (MODE === 'facts') { const { lines, ...arm } = DATA.arm; console.log(JSON.stringify({ ...DATA, arm: { ...arm, recover: arm.recover.length, lostPids: arm.lostPids.length, lines: Object.keys(lines).join(' ') } }, null, 1)); return; }
  console.log('checkers:', DATA.checkers.map(c => `${c.command} -> exit ${c.exit}`).join('; '));
  console.log('host check:', DATA.host.command, 'exit', DATA.host.exit.code, 'output at', DATA.host.events.map(e => e.ms + ' ms').join(', '), 'end', DATA.host.exit.ms, 'ms');
  console.log('film anchors:', JSON.stringify(DATA.live.film));
  DATA.mode = MODE; DATA.stills = ARGS.map(Number); DATA.tag = TAG;
  if (MODE === 'render') { renderTarget = nextFree('vcrypto-jury', '.mp4'); DATA.target = rel(renderTarget); console.log('rendering to ' + rel(renderTarget)); }
  if (MODE === 'thumb') DATA.thumbName = path.basename(nextFree('thumbnail', '.png'));
  server.listen(0, '127.0.0.1', () => {
    const port = server.address().port;
    launch(`http://127.0.0.1:${port}/jury.html?mode=${MODE}`, MODE === 'thumb' ? '1280,720' : '1920,1080');
  });
})().catch(e => { console.error('FATAL ' + (e.stack || e)); process.exit(1); });
