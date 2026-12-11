// Renders the demo video from real terminal recordings (video/rec/*.tsv).
//   node video/build.js render           -> video/out/vcrypto-demo.webm (1920x1080, 30 fps, VP9)
//   node video/build.js still 12.5 [...]  -> video/out/still-12.5.png (frame preview)
// Recordings: bash scripts/demo.sh N | while IFS= read -r l; do printf '%s\t%s\n' "$EPOCHREALTIME" "$l"; done
// Needs Google Chrome (headless). No other dependencies.
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), { spawn } = require('child_process');
const DIR = __dirname, OUT = path.join(DIR, 'out');
const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
fs.mkdirSync(OUT, { recursive: true });

function loadScene(n) {
  const rows = fs.readFileSync(path.join(DIR, 'rec', `scene${n}.tsv`), 'utf8').split('\n').filter(Boolean)
    .map(r => { const i = r.indexOf('\t'); return { t: parseFloat(r.slice(0, i)), s: r.slice(i + 1).replace(/\x1b\[[0-9;]*m/g, '') }; })
    .filter(r => r.s.trim() !== '' && !/^=== /.test(r.s));
  return rows.map(r => ({ t: r.t - rows[0].t, s: (/^\s*\d* ?\S*devc-vcrypto\s{4,}|^\s+pid name/.test(r.s) ? r.s.replace(/ {4,}/g, '   ') : r.s).replace(/\s+$/, '') }));
}
const data = {};
for (const n of [1, 2, 3, 6, 7, 8, 9, "arm"]) if (fs.existsSync(path.join(DIR, 'rec', `scene${n}.tsv`))) data['scene' + n] = loadScene(n);

// Code spotlights are cut verbatim from the sources at build time, so the video always shows the real code.
function snip(file, from, to, extra = [], back = 0) {
  const L = fs.readFileSync(path.join(DIR, '..', file), 'utf8').split('\n');
  const a = L.findIndex(l => from.test(l)) - back, b = L.findIndex((l, i) => i > a && to.test(l));
  if (a < 0 || b < 0) throw new Error(`snippet not found in ${file}: ${from}`);
  return { file, line: a + 1, lines: L.slice(a, b + 1).concat(extra).map(l => l.replace(/\t/g, '    ')) };
}
data.code = {
  priv: snip('driver/main.c', /^static int drop_privileges/, /^}/),
  late: snip('driver/vcrypto_hw.c', /if \(ts\.tv_sec > deadline\.tv_sec \|\|/, /return ETIMEDOUT;/, ['        }']),
  reclaim: snip('driver/vcrypto_hw.c', /^ \* A virtio reset does not make/, /^}/, [], 1),
  retry: snip('plugin/qcrypto_vcrypto.c', /^\/\* the driver gave up on the device/, /^}/),
};

const logo = f => fs.existsSync(path.join(DIR, '..', 'branding', f)) ? path.join(DIR, '..', 'branding', f) : null;
const files = {
  '/render.html': [path.join(DIR, 'render.html'), 'text/html'],
  '/mark.svg': [logo('mark.svg'), 'image/svg+xml'],
  '/logo-dark.svg': [logo('logo-dark.svg'), 'image/svg+xml'],
  '/wordmark-light.svg': [logo('wordmark-light.svg'), 'image/svg+xml'],
};

const mode = process.argv[2] || 'render';
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/data.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify(data)); }
  if (u.pathname === '/upload' && req.method === 'POST') {
    const name = path.basename(u.searchParams.get('name') || 'vcrypto-demo.webm');
    const chunks = []; req.on('data', c => chunks.push(c));
    req.on('end', () => { fs.writeFileSync(path.join(OUT, name), Buffer.concat(chunks)); res.end('ok');
      console.log(`wrote video/out/${name} (${(Buffer.concat(chunks).length / 1e6).toFixed(1)} MB)`); if (mode === 'render') done(0); });
    return;
  }
  if (u.pathname === '/log') { let b = ''; req.on('data', c => b += c); req.on('end', () => { console.log('[page] ' + b); res.end(); if (/^FATAL/.test(b)) done(1); }); return; }
  const f = files[u.pathname];
  if (!f || !f[0]) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'content-type': f[1] }); fs.createReadStream(f[0]).pipe(res);
});
let chrome;
function done(code) { try { chrome && chrome.kill(); } catch (e) {} server.close(); setTimeout(() => process.exit(code), 300); }

server.listen(0, '127.0.0.1', async () => {
  const port = server.address().port, base = `http://127.0.0.1:${port}/render.html`;
  const common = ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--mute-audio', '--no-first-run',
    `--user-data-dir=${path.join(require('os').tmpdir(), 'vcrypto-video-chrome')}`];
  if (mode === 'still') {
    for (const t of process.argv.slice(3)) {
      const png = path.join(OUT, `still-${t}.png`);
      await new Promise(r => { const c = spawn(CHROME, [...common, '--window-size=1920,1080', '--virtual-time-budget=4000',
        `--screenshot=${png}`, `${base}?still=${t}`], { stdio: 'ignore' }); c.on('exit', r); });
      console.log('wrote ' + path.relative(process.cwd(), png));
    }
    return done(0);
  }
  chrome = spawn(CHROME, [...common, '--window-size=1920,1080', '--remote-debugging-port=0', `${base}?render=1`], { stdio: 'ignore' });
  chrome.on('exit', c => { console.log('chrome exited ' + c); });
});
