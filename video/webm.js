// SPDX-License-Identifier: Apache-2.0
// A minimal WebM (Matroska) muxer for VP9 frames from WebCodecs. The same code as in
// video/render.html, as a file of its own for video/live.html.
'use strict';
function ebmlId(id) { const b = []; while (id > 0) { b.unshift(id & 255); id = Math.floor(id / 256); } return b; }
function vsize(n) { const b = [0x01]; for (let i = 6; i >= 0; i--) b.push(Math.floor(n / Math.pow(256, i)) & 255); return b; }
function uint(n) { const b = []; do { b.unshift(n & 255); n = Math.floor(n / 256); } while (n > 0); return b; }
function el(id, payload) { const p = payload instanceof Uint8Array ? payload : new Uint8Array(payload); const h = [...ebmlId(id), ...vsize(p.length)]; const o = new Uint8Array(h.length + p.length); o.set(h); o.set(p, h.length); return o; }
function cat(parts) { const n = parts.reduce((a, p) => a + p.length, 0), o = new Uint8Array(n); let k = 0; for (const p of parts) { o.set(p, k); k += p.length; } return o; }
const str = s => new TextEncoder().encode(s);
function f64(x) { const b = new Uint8Array(8); new DataView(b.buffer).setFloat64(0, x); return b; }
function muxWebM(chunks, w, h, durMs, FPS) {
  const header = el(0x1A45DFA3, cat([el(0x4286, uint(1)), el(0x42F7, uint(1)), el(0x42F2, uint(4)), el(0x42F3, uint(8)), el(0x4282, str('webm')), el(0x4287, uint(4)), el(0x4285, uint(2))]));
  const info = el(0x1549A966, cat([el(0x2AD7B1, uint(1000000)), el(0x4D80, str('vcrypto-video')), el(0x5741, str('vcrypto-video')), el(0x4489, f64(durMs))]));
  const tracks = el(0x1654AE6B, el(0xAE, cat([el(0xD7, uint(1)), el(0x73C5, uint(1)), el(0x83, uint(1)), el(0x86, str('V_VP9')), el(0x23E383, uint(Math.round(1e9 / FPS))),
    el(0xE0, cat([el(0xB0, uint(w)), el(0xBA, uint(h))]))])));
  const clusters = []; let cur = null, base = 0;
  const flush = () => { if (cur) clusters.push({ ms: base, bytes: el(0x1F43B675, cat([el(0xE7, uint(base)), ...cur])) }); };
  for (const c of chunks) {
    const ms = Math.round(c.ts / 1000);
    if (!cur || (c.key && cur.length) || ms - base > 30000) { flush(); cur = []; base = ms; }
    const rel = ms - base, blk = new Uint8Array(4 + c.data.length); blk[0] = 0x81; blk[1] = (rel >> 8) & 255; blk[2] = rel & 255; blk[3] = c.key ? 0x80 : 0; blk.set(c.data, 4);
    cur.push(el(0xA3, blk));
  }
  flush();
  // Cues (seek index) before the clusters; fixed 8-byte integers keep its size independent of the offsets
  const u8 = n => { const b = new Uint8Array(8); for (let i = 7; i >= 0; i--) { b[i] = n & 255; n = Math.floor(n / 256); } return b; };
  const cues = offs => el(0x1C53BB6B, cat(clusters.map((c, i) => el(0xBB, cat([el(0xB3, u8(c.ms)), el(0xB7, cat([el(0xF7, uint(1)), el(0xF1, u8(offs[i]))]))])))));
  // SeekHead first, so demuxers find the Cues (FFmpeg seeks blindly without it)
  const seekHead = (pi, pt, pc) => el(0x114D9B74, cat([[0x1549A966, pi], [0x1654AE6B, pt], [0x1C53BB6B, pc]].map(([id, p]) => el(0x4DBB, cat([el(0x53AB, ebmlId(id)), el(0x53AC, u8(p))])))));
  const sh = seekHead(0, 0, 0).length, cueLen = cues(clusters.map(() => 0)).length;
  const lead = sh + info.length + tracks.length + cueLen, offs = []; let o = lead;
  for (const c of clusters) { offs.push(o); o += c.bytes.length; }
  return cat([header, el(0x18538067, cat([seekHead(sh, sh + info.length, sh + info.length + tracks.length), info, tracks, cues(offs), ...clusters.map(c => c.bytes)]))]);
}

