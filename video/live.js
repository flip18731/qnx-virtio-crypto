// SPDX-License-Identifier: Apache-2.0
// Renders the recorded terminal session (evidence/live-run.cast) as a video. See video/LIVE.md.
//   node video/live.js render              -> video/out/vcrypto-live.webm (1920x1080, 30 fps, VP9)
//   node video/live.js still 0 30 66 110   -> video/out/live-still-30.png ... (frame previews)
// Every number on the cards is read from the evidence files and checked first by the
// tests/check-*.cjs scripts: the build stops if a file does not pass.
// Needs Google Chrome (headless). No other dependencies.
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), { spawn } = require('child_process');
const DIR = __dirname, ROOT = path.join(DIR, '..'), OUT = path.join(DIR, 'out');
const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
fs.mkdirSync(OUT, { recursive: true });
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

// --- facts for the cards, from the checked evidence ---
const { checkLog, checkCast } = require('../tests/check-live.cjs');
const castFile = process.env.CAST || 'evidence/live-run.cast';
const liveLog = checkLog(read(castFile.replace(/\.cast$/, '.log'))), rec = checkCast(read(castFile), liveLog);
const msix = require('../tests/check-msix.cjs').check(read('evidence/msix-run.log'));
const demo = require('../tests/check-demo.cjs').check(read('evidence/demo-run-msix.log'));
const res = read('evidence/resilience-recheck.log').replace(/\r/g, '').split('\n');
const line = (re, from = 0) => { const i = res.findIndex((l, k) => k >= from && re.test(l)); if (i < 0) throw Error('not in evidence/resilience-recheck.log: ' + re); return i; };
const v = line(/^VERIFIED pid=\d+ chunks=\d+ dual=\d+ recoveries=100 repairs=1$/);
const source = res[line(/^[0-9a-f]{64} {2}source\.img$/)], current = res[line(/^[0-9a-f]{64} {2}current\.img$/, v)];
if (source.slice(0, 64) !== current.slice(0, 64)) throw Error('the installed image does not have the digest of the source');
const repo = (read('docs/DEVPOST.md').match(/https:\/\/(github\.com\/[\w.-]+\/[\w.-]+)\/blob\//) || [])[1];
if (!repo) throw Error('no repository address in docs/DEVPOST.md');
// requests over the whole session: each driver process counts from 0, so add up what the
// dashboard last showed for each of them
const { Term, parseCast } = require('./term.js');
const cast = parseCast(read(castFile)), term = new Term(cast.cols, cast.rows), perPid = new Map();
for (const [, s] of cast.events) {
  term.feed(s);
  const pid = (term.line(0).match(/\bpid (\d+) /) || [])[1], tot = (term.text().match(/\btotal ([\d,]+) requests/) || [])[1];
  if (pid && tot) perPid.set(pid, Math.max(perPid.get(pid) || 0, +tot.replace(/,/g, '')));
}
const served = [...perPid.values()].reduce((a, b) => a + b, 0);
if (perPid.size !== rec.pids.length || [...perPid.values()].pop() !== liveLog.requests) throw Error('the request totals on the dashboard do not fit the log');
const data = {
  facts: { requests: liveLog.requests, served, driverPids: perPid.size, restartGapsMs: rec.gaps, limited: [...rec.limited] },
  resilience: { verified: res[v], installed: res[line(/^INSTALLED2 readback=verified bytes=\d+$/, v)], source, current },
  more: { msixChecks: msix.checks, adversarialChecks: demo.adversarialChecks, fuzzMessages: demo.fuzzMessages - 100000 },
  repo,
};

const files = {
  '/live.html': [path.join(DIR, 'live.html'), 'text/html'],
  '/term.js': [path.join(DIR, 'term.js'), 'text/javascript'],
  '/webm.js': [path.join(DIR, 'webm.js'), 'text/javascript'],
  '/cast': [path.join(ROOT, castFile), 'text/plain; charset=utf-8'],
  '/mark.svg': [path.join(ROOT, 'branding', 'mark.svg'), 'image/svg+xml'],
};

const mode = process.argv[2] || 'render';
const server = http.createServer((req, res2) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/data.json') { res2.writeHead(200, { 'content-type': 'application/json' }); return res2.end(JSON.stringify(data)); }
  if (u.pathname === '/upload' && req.method === 'POST') {
    const name = path.basename(u.searchParams.get('name') || 'vcrypto-live.webm');
    const chunks = []; req.on('data', c => chunks.push(c));
    req.on('end', () => { fs.writeFileSync(path.join(OUT, name), Buffer.concat(chunks)); res2.end('ok');
      console.log(`wrote video/out/${name} (${(Buffer.concat(chunks).length / 1e6).toFixed(1)} MB)`); if (mode === 'render') done(0); });
    return;
  }
  if (u.pathname === '/log') { let b = ''; req.on('data', c => b += c); req.on('end', () => { console.log('[page] ' + b); res2.end(); if (/^FATAL/.test(b)) done(1); }); return; }
  const f = files[u.pathname];
  if (!f || !fs.existsSync(f[0])) { res2.writeHead(404); return res2.end(); }
  res2.writeHead(200, { 'content-type': f[1] }); fs.createReadStream(f[0]).pipe(res2);
});
let chrome;
function done(code) { try { chrome && chrome.kill(); } catch (e) {} server.close(); setTimeout(() => process.exit(code), 300); }

server.listen(0, '127.0.0.1', async () => {
  const port = server.address().port, base = `http://127.0.0.1:${port}/live.html`;
  const common = ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--mute-audio', '--no-first-run',
    `--user-data-dir=${path.join(require('os').tmpdir(), 'vcrypto-video-chrome')}`];
  if (mode === 'still') {
    for (const t of process.argv.slice(3)) {
      const png = path.join(OUT, `live-still-${t}.png`);
      await new Promise(r => { const c = spawn(CHROME, [...common, '--window-size=1920,1080', '--virtual-time-budget=6000',
        `--screenshot=${png}`, `${base}?still=${t}`], { stdio: 'ignore' }); c.on('exit', r); });
      console.log('wrote ' + path.relative(process.cwd(), png));
    }
    return done(0);
  }
  if (mode === 'serve') return console.log(`open ${base} in Chrome (Ctrl+C to stop)`);
  chrome = spawn(CHROME, [...common, '--window-size=1920,1080', '--remote-debugging-port=0', `${base}?render=1`], { stdio: 'ignore' });
  chrome.on('exit', c => { console.log('chrome exited ' + c); });
});
