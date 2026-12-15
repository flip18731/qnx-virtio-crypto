// SPDX-License-Identifier: Apache-2.0
// A small MP4 writer and reader for one H.264 video track, used by video/jury/.
//   muxMP4(samples, opts)  -> Uint8Array   samples in decode order: { data, key, cts } with
//                                           data in AVCC form (length-prefixed NAL units)
//   readMP4(bytes)         -> { brands, tracks: [{ handler, codec, width, height, timescale,
//                                duration, samples, deltas, keys, offsets, sizes, avcC }], ... }
// Constant frame rate, no edit list, no audio, the movie header before the media data.
// Works in Node.js and in the browser.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.MP4 = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  const enc = s => Array.from(s, c => c.charCodeAt(0));
  const u8 = n => [n & 255];
  const u16 = n => [(n >>> 8) & 255, n & 255];
  const u32 = n => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  function cat(parts) {
    let n = 0; for (const p of parts) n += p.length;
    const o = new Uint8Array(n); let k = 0;
    for (const p of parts) { o.set(p, k); k += p.length; }
    return o;
  }
  function box(type, ...parts) {
    const body = cat(parts.map(p => p instanceof Uint8Array ? p : new Uint8Array(p)));
    return cat([new Uint8Array([...u32(body.length + 8), ...enc(type)]), body]);
  }
  const full = (type, version, flags, ...parts) => box(type, [version, ...u32(flags).slice(1)], ...parts);
  const MATRIX = [...u32(0x00010000), ...u32(0), ...u32(0), ...u32(0), ...u32(0x00010000), ...u32(0), ...u32(0), ...u32(0), ...u32(0x40000000)];

  function muxMP4(samples, o) {
    const { width, height, fps, avcC } = o;
    const scale = fps * 1000, delta = 1000, n = samples.length;           // media time scale: 1/30000 s
    const movieScale = 1000, durMedia = n * delta, durMovie = Math.round(n * 1000 / fps);
    for (let i = 1; i < n; i++) if (samples[i].cts < samples[i - 1].cts) throw Error('frames out of order: B-frames are not supported here');
    const ftyp = box('ftyp', enc('isom'), u32(0x200), enc('isom'), enc('iso2'), enc('avc1'), enc('mp41'));
    const stbl = offsets => box('stbl',
      full('stsd', 0, 0, u32(1), box('avc1',
        [0, 0, 0, 0, 0, 0], u16(1),                                   // reserved, data reference index
        u16(0), u16(0), u32(0), u32(0), u32(0),                       // pre-defined, reserved
        u16(width), u16(height), u32(0x00480000), u32(0x00480000),    // 72 dpi
        u32(0), u16(1), [0], new Array(31).fill(0),                   // frame count 1, empty compressor name
        u16(0x18), u16(0xffff),
        box('avcC', avcC),
        box('pasp', u32(1), u32(1)))),
      full('stts', 0, 0, u32(1), u32(n), u32(delta)),
      full('stss', 0, 0, u32(samples.filter(s => s.key).length), ...samples.map((s, i) => s.key ? u32(i + 1) : []).filter(a => a.length)),
      full('stsc', 0, 0, u32(1), u32(1), u32(1), u32(1)),            // one sample per chunk
      full('stsz', 0, 0, u32(0), u32(n), ...samples.map(s => u32(s.data.length))),
      full('stco', 0, 0, u32(n), ...offsets.map(u32)));
    const moov = offsets => box('moov',
      full('mvhd', 0, 0, u32(0), u32(0), u32(movieScale), u32(durMovie), u32(0x00010000), u16(0x0100), u16(0), u32(0), u32(0), MATRIX,
        new Array(24).fill(0), u32(2)),
      box('trak',
        full('tkhd', 0, 3, u32(0), u32(0), u32(1), u32(0), u32(durMovie), u32(0), u32(0), u16(0), u16(0), u16(0), u16(0), MATRIX,
          u32(width * 65536), u32(height * 65536)),
        box('mdia',
          full('mdhd', 0, 0, u32(0), u32(0), u32(scale), u32(durMedia), u16(0x55c4), u16(0)),   // language "und"
          full('hdlr', 0, 0, u32(0), enc('vide'), u32(0), u32(0), u32(0), enc('VideoHandler'), [0]),
          box('minf',
            full('vmhd', 0, 1, u16(0), u16(0), u16(0), u16(0)),
            box('dinf', full('dref', 0, 0, u32(1), full('url ', 0, 1))),
            stbl(offsets)))));
    const probe = moov(samples.map(() => 0));                        // the size does not depend on the offsets
    let at = ftyp.length + probe.length + 8;
    const offsets = samples.map(s => { const o = at; at += s.data.length; return o; });
    if (at > 0xffffffff) throw Error('file too large for 32-bit offsets');
    const mdatSize = at - ftyp.length - probe.length;
    const out = new Uint8Array(at);
    out.set(ftyp, 0);
    const mv = moov(offsets); if (mv.length !== probe.length) throw Error('moov size changed');
    out.set(mv, ftyp.length);
    let k = ftyp.length + mv.length;
    out.set([...u32(mdatSize), ...enc('mdat')], k); k += 8;
    for (const s of samples) { out.set(s.data, k); k += s.data.length; }
    return out;
  }

  // ---------- reader ----------
  function readMP4(b) {
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const str = (o, n) => String.fromCharCode(...b.subarray(o, o + n));
    function children(o, end) {
      const out = [];
      while (o + 8 <= end) {
        let size = dv.getUint32(o), type = str(o + 4, 4), hdr = 8;
        if (size === 1) { size = Number(dv.getBigUint64(o + 8)); hdr = 16; }
        if (size === 0) size = end - o;
        if (size < hdr || o + size > end) throw Error(`bad box ${type} at ${o}`);
        out.push({ type, o, size, body: o + hdr, end: o + size });
        o += size;
      }
      return out;
    }
    const find = (list, t) => list.find(x => x.type === t);
    const top = children(0, b.length);
    const res = { topLevel: top.map(x => x.type), tracks: [] };
    const ft = find(top, 'ftyp'); if (ft) res.brands = [str(ft.body, 4), ...Array.from({ length: (ft.end - ft.body - 8) / 4 }, (_, i) => str(ft.body + 8 + 4 * i, 4))];
    const moov = find(top, 'moov'); if (!moov) throw Error('no moov');
    const mk = children(moov.body, moov.end);
    const mvhd = find(mk, 'mvhd'); res.movieTimescale = dv.getUint32(mvhd.body + 12); res.movieDuration = dv.getUint32(mvhd.body + 16);
    for (const trak of mk.filter(x => x.type === 'trak')) {
      const tk = children(trak.body, trak.end), mdia = find(tk, 'mdia'), md = children(mdia.body, mdia.end);
      const mdhd = find(md, 'mdhd'), hdlr = find(md, 'hdlr');
      const t = { handler: str(hdlr.body + 8, 4), timescale: dv.getUint32(mdhd.body + 12), duration: dv.getUint32(mdhd.body + 16) };
      const edts = find(tk, 'edts'); t.editList = !!edts;
      const minf = find(md, 'minf'), stbl = find(children(minf.body, minf.end), 'stbl'), st = children(stbl.body, stbl.end);
      const stsd = find(st, 'stsd'), entry = children(stsd.body + 8, stsd.end)[0];
      t.codec = entry.type;
      if (entry.type === 'avc1') {
        t.width = dv.getUint16(entry.body + 24); t.height = dv.getUint16(entry.body + 26);
        const sub = children(entry.body + 78, entry.end), avcC = find(sub, 'avcC');
        if (avcC) { t.avcC = b.slice(avcC.body, avcC.end); t.profile = t.avcC[1]; t.level = t.avcC[3]; }
      }
      const stts = find(st, 'stts'); t.deltas = [];
      for (let i = 0, n = dv.getUint32(stts.body + 4); i < n; i++) t.deltas.push([dv.getUint32(stts.body + 8 + 8 * i), dv.getUint32(stts.body + 12 + 8 * i)]);
      t.samples = t.deltas.reduce((a, d) => a + d[0], 0);
      t.ctts = !!find(st, 'ctts');
      const stss = find(st, 'stss'); t.keys = [];
      if (stss) for (let i = 0, n = dv.getUint32(stss.body + 4); i < n; i++) t.keys.push(dv.getUint32(stss.body + 8 + 4 * i));
      const stsz = find(st, 'stsz'), fixed = dv.getUint32(stsz.body + 4), cnt = dv.getUint32(stsz.body + 8);
      t.sizes = Array.from({ length: cnt }, (_, i) => fixed || dv.getUint32(stsz.body + 12 + 4 * i));
      const stco = find(st, 'stco'), co64 = find(st, 'co64'); t.chunkOffsets = [];
      if (stco) for (let i = 0, n = dv.getUint32(stco.body + 4); i < n; i++) t.chunkOffsets.push(dv.getUint32(stco.body + 8 + 4 * i));
      if (co64) for (let i = 0, n = dv.getUint32(co64.body + 4); i < n; i++) t.chunkOffsets.push(Number(dv.getBigUint64(co64.body + 8 + 8 * i)));
      const stsc = find(st, 'stsc'), runs = [];
      for (let i = 0, n = dv.getUint32(stsc.body + 4); i < n; i++) runs.push([dv.getUint32(stsc.body + 8 + 12 * i), dv.getUint32(stsc.body + 12 + 12 * i)]);
      t.offsets = []; let s = 0;
      for (let c = 0; c < t.chunkOffsets.length; c++) {
        const per = runs.filter(r => r[0] <= c + 1).pop()[1]; let o = t.chunkOffsets[c];
        for (let j = 0; j < per && s < t.sizes.length; j++, s++) { t.offsets.push(o); o += t.sizes[s]; }
      }
      res.tracks.push(t);
    }
    return res;
  }
  return { muxMP4, readMP4 };
});
