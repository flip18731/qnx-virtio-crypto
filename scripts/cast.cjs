#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Terminal recordings without extra software (Node.js 20+).
//
//   node scripts/cast.cjs record OUT.cast 100x34 'command on the target'
//       Runs the command on the QNX target over ssh with a terminal and writes what
//       it prints, with its timing, in the asciinema v2 format. Uses QNX_SSH_HOST,
//       QNX_SSH_PORT and QNX_SSH_KEY like scripts/env.sh (scripts/live.sh record sets them).
//   node scripts/cast.cjs svg IN.cast OUT.svg --at 92
//       The screen 92 seconds into the recording, as a picture.
//   node scripts/cast.cjs svg IN.cast OUT.svg --play [--step 1] [--watch 'DRIVER DOWN']
//       The whole recording as an animated picture: one frame every --step seconds,
//       and one more whenever a --watch text appears on the screen.
//   node scripts/cast.cjs text IN.cast --at 92
//       The screen as plain text.
//   node scripts/cast.cjs cues IN.cast 'text' ['text' ...]
//       When each text first appears on the screen.
'use strict';
const fs = require('fs'), path = require('path');
const { Term, prims, parseCast } = require(path.join(__dirname, '..', 'video', 'term.js'));

const argv = process.argv.slice(2);
const cmd = argv.shift();
const opt = (name, dflt) => { const i = argv.indexOf('--' + name); if (i < 0) return dflt; const v = argv[i + 1]; argv.splice(i, 2); return v; };
const flag = name => { const i = argv.indexOf('--' + name); if (i < 0) return false; argv.splice(i, 1); return true; };
const optAll = name => { const a = []; for (let v; (v = opt(name)) !== undefined;) a.push(v); return a; };

function usage() {
  console.error(fs.readFileSync(__filename, 'utf8').split('\n').slice(2, 18).map(l => l.replace(/^\/\/ ?/, '')).join('\n'));
  process.exit(2);
}

// ---- record -------------------------------------------------------------------------------
if (cmd === 'record') {
  const { spawn } = require('child_process'), { StringDecoder } = require('string_decoder');
  const title = opt('title', 'QNX OS 8.0 target');
  const [out, size, remote] = argv;
  if (!remote || !/^\d+x\d+$/.test(size || '')) usage();
  const [cols, rows] = size.split('x').map(Number);
  const key = process.env.QNX_SSH_KEY || path.join(process.env.HOME || process.env.USERPROFILE || '.', '.ssh', 'id_ed25519');
  const args = ['-tt', '-p', process.env.QNX_SSH_PORT || '2222', '-i', key, '-o', 'StrictHostKeyChecking=no',
    '-o', 'UserKnownHostsFile=/dev/null', '-o', 'LogLevel=ERROR', 'root@' + (process.env.QNX_SSH_HOST || '127.0.0.1'), remote];
  const ssh = spawn(process.env.SSH || 'ssh', args, { stdio: ['ignore', 'pipe', 'inherit'] });
  const lines = [JSON.stringify({ version: 2, width: cols, height: rows, title })];
  const dec = new StringDecoder('utf8');          // a character may arrive in two pieces
  const t0 = process.hrtime.bigint();
  const now = () => Number(process.hrtime.bigint() - t0) / 1e9;
  ssh.stdout.on('data', d => { const s = dec.write(d); if (s) lines.push(JSON.stringify([+now().toFixed(4), 'o', s])); });
  ssh.on('error', e => { console.error('cast: cannot start ssh: ' + e.message); process.exit(1); });
  ssh.on('close', code => {
    fs.writeFileSync(out, lines.join('\n') + '\n');
    console.log(`cast: ${out}: ${lines.length - 1} events, ${now().toFixed(1)} s, the command ended with status ${code}`);
    process.exit(code || 0);
  });
  return;
}

if (!['svg', 'text', 'cues'].includes(cmd) || !argv[0]) usage();
const cast = parseCast(fs.readFileSync(argv[0], 'utf8'));
const END = cast.events.length ? cast.events[cast.events.length - 1][0] : 0;

// Replay the recording and call back at the given times (ascending) and at every event.
function replay(times, onTime, onEvent) {
  const term = new Term(cast.cols, cast.rows);
  let k = 0, caption = '';
  for (const [t, data] of cast.events) {
    while (k < times.length && t > times[k]) { onTime(times[k], term, caption); k++; }
    term.feed(data);
    // the scenario prints "=== N. title ===" when an act begins: that is the caption
    const m = /=== (\d+\. [^=\x1b]+?) ===/.exec(data.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, ''));
    if (m) caption = m[1];
    if (onEvent) onEvent(t, term, caption);
  }
  while (k < times.length) { onTime(times[k], term, caption); k++; }
}

if (cmd === 'cues') {
  const want = argv.slice(1), seen = new Map();
  replay([], null, (t, term) => { const s = term.text(); for (const w of want) if (!seen.has(w) && s.includes(w)) seen.set(w, t); });
  for (const w of want) console.log((seen.has(w) ? seen.get(w).toFixed(1) : '-').padStart(7) + '  ' + w);
  console.log(END.toFixed(1).padStart(7) + '  (end of the recording)');
  return;
}

if (cmd === 'text') {
  const at = +opt('at', END);
  replay([at], (t, term) => console.log(term.text()));
  return;
}

// ---- svg ----------------------------------------------------------------------------------
const out = argv[1];
if (!out) usage();
const play = flag('play'), step = +opt('step', 1), watch = optAll('watch');
const at = opt('at'), from = +opt('from', 0), hold = +opt('hold', 4);
const headline = opt('title', cast.title);
const note = opt('note', '');

// The look: the dark terminal of docs/img/scene10.svg.
const CW = 8.4, LH = 19, FS = 14, PADX = 20, BAR = 34, TOP = BAR + 8, FOOT = 40;
const W = Math.round(PADX * 2 + cast.cols * CW), TERM_H = cast.rows * LH, H = TOP + TERM_H + 8 + FOOT;
const FONT = 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace';
const n1 = v => String(Math.round(v * 10) / 10);
const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const clock = s => Math.floor(s / 60) + ':' + String(Math.floor(s % 60)).padStart(2, '0');

const defs = new Map();          // row content -> id
const defText = [];
function rowId(row) {
  const p = prims(row);
  if (!p.length) return null;
  const key = JSON.stringify(p);
  let id = defs.get(key);
  if (id === undefined) {
    id = 'r' + defs.size.toString(36);
    defs.set(key, id);
    let g = '';
    for (const q of p) {
      const x = n1(PADX + q.col * CW);
      if (q.t === 'bg') g += `<rect class="b${q.cls}" x="${x}" y="1.5" width="${n1(q.n * CW)}" height="16" rx="2"/>`;
      else if (q.t === 'rule') g += `<rect class="${q.cls || 'd'}" x="${x}" y="9" width="${n1(q.n * CW)}" height="1"/>`;
      else if (q.t === 'bar') { const h = Math.max(1.5, q.k * 2); g += `<rect class="${q.cls || 'd'}" x="${x}" y="${n1(17 - h)}" width="${n1(CW - 1)}" height="${n1(h)}"/>`; }
      else {
        const len = Array.from(q.s).length;
        g += `<text${q.cls ? ` class="${q.cls}"` : ''} x="${x}" y="14"${len > 1 ? ` textLength="${n1(len * CW)}"` : ''}>${esc(q.s)}</text>`;
      }
    }
    defText.push(`<g id="${id}">${g}</g>`);
  }
  return id;
}

function frameBody(term, caption, t) {
  let s = '';
  for (let y = 0; y < term.rows; y++) {
    const id = rowId(term.grid[y]);
    if (id) s += `<use href="#${id}" y="${TOP + y * LH}"/>`;
  }
  const fy = TOP + TERM_H + 8;
  s += `<text class="b" x="${PADX}" y="${fy + 24}">${esc(caption || 'starting the driver')}</text>`;
  s += `<text class="d" x="${W - PADX}" y="${fy + 24}" text-anchor="end">${clock(t)} of ${clock(END)}${note ? ' · ' + esc(note) : ''}</text>`;
  return s;
}

// which moments to show
let times = [];
if (play) {
  const start = Math.max(from, cast.events.length ? cast.events[0][0] : 0);
  for (let t = start; t < END; t += step) times.push(+t.toFixed(3));
  times.push(END + 0.001);
  if (watch.length) {                     // the instant a watched text appears, too
    const on = new Map(watch.map(w => [w, false]));
    replay([], null, (t, term) => {
      const s = term.text();
      for (const w of watch) { const has = s.includes(w); if (has && !on.get(w) && t >= start) times.push(+(t + 0.02).toFixed(3)); on.set(w, has); }
    });
    times = [...new Set(times)].sort((a, b) => a - b);
  }
} else {
  times = [at === undefined ? END + 0.001 : +at];
}

const frames = [];
replay(times, (t, term, caption) => frames.push({ t: Math.min(t, END), body: frameBody(term, caption, Math.min(t, END)) }));

const css = [
  `text{font-family:${FONT};font-size:${FS}px;white-space:pre}`,
  '.b{fill:#f0f6fc;font-weight:700}.d{fill:#7d8590}.r{fill:#ff7b72;font-weight:700}.g{fill:#56d364}.y{fill:#e3b341}',
  '.c{fill:#56d4dd;font-weight:700}.R{fill:#fff;font-weight:700}.G{fill:#0d1117;font-weight:700}.bR{fill:#da3633}.bG{fill:#3fb950}',
];
let reel = '';
if (frames.length > 1) {
  const total = frames[frames.length - 1].t - frames[0].t + hold;
  let kf = '';
  frames.forEach((f, i) => { kf += `${(100 * (f.t - frames[0].t) / total).toFixed(3)}%{transform:translateX(${-i * W}px)}`; });
  css.push(`@keyframes reel{${kf}}`, `.reel{animation:reel ${n1(total)}s step-end infinite}`,
    '@keyframes prog{from{transform:scaleX(0)}to{transform:scaleX(1)}}',
    `.prog{transform-origin:0 0;animation:prog ${n1(total)}s linear infinite}`);
  reel = '<g class="reel">' + frames.map((f, i) => `<g transform="translate(${i * W} 0)">${f.body}</g>`).join('\n') + '</g>\n' +
    `<rect class="prog" x="0" y="${H - 3}" width="${W}" height="3" fill="#56d4dd"/>`;
} else {
  reel = frames[0].body;
}

const label = `${headline}${frames.length > 1 ? ', a recorded terminal session replayed at its own speed' : ''}`;
const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label).replace(/"/g, '&quot;')}">
<style>${css.join('')}</style>
<clipPath id="win"><rect width="${W}" height="${H}" rx="10"/></clipPath>
<g clip-path="url(#win)">
<rect width="${W}" height="${H}" fill="#0d1117"/>
<rect width="${W}" height="${BAR}" fill="#161b22"/>
<circle cx="20" cy="17" r="6" fill="#ff5f57"/><circle cx="40" cy="17" r="6" fill="#febc2e"/><circle cx="60" cy="17" r="6" fill="#28c840"/>
<text x="84" y="22" style="font-size:13px" fill="#8b949e">${esc(headline)}</text>
<rect y="${TOP + TERM_H + 8}" width="${W}" height="${FOOT}" fill="#161b22"/>
<defs>
${defText.join('\n')}
</defs>
<g fill="#c9d1d9">
${reel}
</g>
</g>
</svg>
`;
fs.writeFileSync(out, svg);
console.log(`cast: ${out}: ${frames.length} frame(s), ${defs.size} different rows, ${(svg.length / 1024).toFixed(0)} KiB`);
