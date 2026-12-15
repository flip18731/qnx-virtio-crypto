// SPDX-License-Identifier: Apache-2.0
// Builds docs/img/gallery-3-live.png (1500x1000) for the submission gallery: one frame of the
// recorded terminal session (evidence/live-run.cast) with four notes beside it.
//   node video/gallery.js
// The frame is the moment at which four processes are LIMITED and a new client has passed its
// known-answer test. The numbers in the notes are read from that screen; the build stops if
// the recording does not pass tests/check-live.cjs or the screen does not show them.
// Needs Google Chrome (headless). No other dependencies.
'use strict';
const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const DIR = __dirname, ROOT = path.join(DIR, '..'), OUT = path.join(DIR, 'out');
const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const castFile = process.env.CAST || 'evidence/live-run.cast';
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
fs.mkdirSync(OUT, { recursive: true });

const { checkLog, checkCast } = require('../tests/check-live.cjs');
checkCast(read(castFile), checkLog(read(castFile.replace(/\.cast$/, '.log'))));

// --- the moment, and what the screen says then ---
const { Term, parseCast } = require('./term.js');
const cast = parseCast(read(castFile)), term = new Term(cast.cols, cast.rows);
const shows = s => (s.match(/ LIMITED +\d+ req\/s/g) || []).length === 4 && /=== 5\./.test(s) && /^ ?KAT: 0 failed/m.test(s);
let from = null, until = null, end = 0;
for (const [t, s] of cast.events) {
  term.feed(s); end = t;
  const on = shows(term.text());
  if (from === null && on) from = t;
  else if (from !== null && until === null && !on) until = t;
}
if (from === null) throw Error('the recording never shows four limited processes together with "KAT: 0 failed"');
const at = +(from + Math.min(1, ((until === null ? end : until) - from) / 2)).toFixed(2);
const screen = new Term(cast.cols, cast.rows);
for (const [t, s] of cast.events) { if (t > at) break; screen.feed(s); }
const text = screen.text();
const need = (re, what) => { const m = text.match(re); if (!m) throw Error(`the screen at ${at} s does not show ${what}`); return m; };
const lim = need(/monitor LIMITED (\S+) \(pid \d+\): (\d+) session, (\d+) req\/s/, 'a "monitor LIMITED" event');
const uid = need(/vcguard run \S+ .*-U (\d+):\d+/, 'the guard\'s command line')[1];
const irq = need(/DONE BY +interrupt ([\d,]+) .*watchdog 0 /, 'the completion counters with watchdog 0')[1];
need(/errors 0\b/, 'errors 0');
need(/MSI-X, 2 vectors/, 'the MSI-X line');
const clock = s => Math.floor(s / 60) + ':' + String(Math.floor(s % 60)).padStart(2, '0');

// --- the frame, drawn by the same tool as the pictures in the README ---
const svgFile = path.join(OUT, 'gallery-3-frame.svg');
const r = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'cast.cjs'), 'svg', path.join(ROOT, castFile), svgFile, '--at', String(at)], { encoding: 'utf8' });
if (r.status !== 0) throw Error('scripts/cast.cjs failed: ' + r.stderr);
const svg = fs.readFileSync(svgFile, 'utf8').replace(/ width="(\d+)" height="(\d+)" viewBox/, ' viewBox');

const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
const html = `<!doctype html><meta charset="utf-8"><style>
html,body{margin:0;width:1500px;height:1000px;background:#f3efe6;color:#1c1b19;overflow:hidden}
body{font-family:Georgia,'Times New Roman',serif}
.pad{position:absolute;left:64px;right:64px}
.tag{top:40px;font:13px Consolas,'Cascadia Mono',monospace;letter-spacing:.13em}
.tag span{border:2px solid #1c1b19;padding:6px 10px;display:inline-block}
h1{top:84px;margin:0;font-size:39px;line-height:1.12;letter-spacing:-.005em}
.sub{top:138px;font-size:21px;color:#5d5a52}
.frame{position:absolute;left:64px;top:188px;width:864px;height:723px}
.frame svg{width:100%;height:100%;display:block;border-radius:9px;box-shadow:0 2px 0 #d9d2c3}
ol{position:absolute;left:968px;right:64px;top:188px;margin:0;padding:0;list-style:none;counter-reset:n}
li{counter-increment:n;position:relative;padding:0 0 0 44px;margin:0 0 30px;font-size:20px;line-height:1.36}
li:before{content:counter(n);position:absolute;left:0;top:1px;width:28px;height:28px;border-radius:50%;border:2px solid #1c1b19;
  font:700 15px/28px Consolas,monospace;text-align:center}
li b{display:block;font:700 17px Consolas,'Cascadia Mono',monospace;margin:0 0 5px}
li b i{font-style:normal;background:#ffe08a;padding:1px 5px}
.cap{bottom:26px;font-size:17px;line-height:1.3;color:#5d5a52}
</style>
<div class="pad tag"><span>QNX OS 8.0 · X86_64 GUEST IN QEMU · RECORDED TERMINAL SESSION</span></div>
<h1 class="pad">Four processes hoard the crypto device. A guard limits them.</h1>
<div class="pad sub">devc-vcrypto, a virtio-crypto driver built as a QNX user-space resource manager</div>
<div class="frame">${svg}</div>
<ol>
<li><b><i>LIMITED ${esc(lim[3])} req/s</i></b>Four ${esc(lim[1])} processes took every device session they could get. Each is cut to ${esc(lim[2])} session and ${esc(lim[3])} requests a second. The driver enforces it; the guard only asked.</li>
<li><b><i>uid ${esc(uid)}</i></b>The guard is a separate process and not root. It can make the driver stricter for one client, never weaker.</li>
<li><b><i>KAT: 0 failed</i></b>A client that starts now still gets a session and correct results.</li>
<li><b><i>watchdog 0</i> <i>errors 0</i></b>${esc(irq)} completions woke the driver through MSI-X interrupts. None had to be found by the lost-interrupt watchdog.</li>
</ol>
<div class="pad cap">One frame of ${esc(castFile)}, ${clock(at)} into the session of ${clock(end)}, drawn from the recording by scripts/cast.cjs; nothing in the terminal is edited. The hoarding processes are a test program, the guard uses the committed model (trained on a QNX target), and the device is QEMU's software-backed virtio-crypto.</div>
`;
const page = path.join(OUT, 'gallery-3.html'), png = path.join(ROOT, 'docs', 'img', 'gallery-3-live.png');
fs.writeFileSync(page, html);
const c = spawnSync(CHROME, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', '--force-device-scale-factor=1',
  `--user-data-dir=${path.join(require('os').tmpdir(), 'vcrypto-video-chrome')}`, '--window-size=1500,1000',
  `--screenshot=${png}`, 'file:///' + page.replace(/\\/g, '/')], { stdio: 'ignore' });
if (c.status !== 0 || !fs.existsSync(png)) throw Error('Chrome did not write the picture (set CHROME to its path)');
console.log(`wrote ${path.relative(process.cwd(), png)}: the screen at ${at} s (${clock(at)} of ${clock(end)}), ${lim[1]} limited to ${lim[2]} session and ${lim[3]} req/s`);
