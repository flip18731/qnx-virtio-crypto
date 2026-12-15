// SPDX-License-Identifier: Apache-2.0
// A small terminal screen model: enough of a VT100 to replay what vctop and a
// shell write (colours, cursor home, erase, alternate screen, line wrap).
// Used by scripts/cast.cjs (Node.js) and by video/live.html (browser).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.VCTerm = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // one style is a small integer: bit 0 bold, bit 1 dim, bits 4-7 foreground + 1, bits 8-11 background + 1
  const BOLD = 1, DIM = 2;
  const fgOf = st => ((st >> 4) & 15) - 1, bgOf = st => ((st >> 8) & 15) - 1;

  class Term {
    constructor(cols, rows) {
      this.cols = cols; this.rows = rows;
      this.pending = '';
      this.saved = null;
      this.clear();
    }
    blankRow() { return { ch: new Array(this.cols).fill(' '), st: new Array(this.cols).fill(0) }; }
    clear() {
      this.grid = Array.from({ length: this.rows }, () => this.blankRow());
      this.cx = 0; this.cy = 0; this.st = 0;
    }
    sgr(codes) {
      let st = this.st;
      for (const c of codes) {
        if (c === 0) st = 0;
        else if (c === 1) st |= BOLD;
        else if (c === 2) st |= DIM;
        else if (c === 22) st &= ~(BOLD | DIM);
        else if (c >= 30 && c <= 37) st = (st & ~0xf0) | ((c - 30 + 1) << 4);
        else if (c === 39) st &= ~0xf0;
        else if (c >= 90 && c <= 97) st = (st & ~0xf0) | ((c - 90 + 8 + 1) << 4);
        else if (c >= 40 && c <= 47) st = (st & ~0xf00) | ((c - 40 + 1) << 8);
        else if (c === 49) st &= ~0xf00;
      }
      this.st = st;
    }
    newline() {
      this.cy++;
      if (this.cy >= this.rows) { this.grid.shift(); this.grid.push(this.blankRow()); this.cy = this.rows - 1; }
    }
    feed(str) {
      str = this.pending + str; this.pending = '';
      const cut = /\x1b(\[[0-9;?]*)?$/.exec(str);          // an escape sequence split across two writes
      if (cut) { this.pending = cut[0]; str = str.slice(0, cut.index); }
      const ch = Array.from(str);
      for (let i = 0; i < ch.length; i++) {
        const c = ch[i];
        if (c === '\x1b' && ch[i + 1] === '[') {
          let j = i + 2, p = '';
          while (j < ch.length && !/[@-~]/.test(ch[j])) p += ch[j++];
          const fin = ch[j]; i = j;
          if (fin === 'H') {
            const a = p.split(';');
            this.cy = Math.min(this.rows - 1, Math.max(0, (+a[0] || 1) - 1));
            this.cx = Math.min(this.cols - 1, Math.max(0, (+a[1] || 1) - 1));
          } else if (fin === 'K') {
            const r = this.grid[this.cy];
            for (let x = this.cx; x < this.cols; x++) { r.ch[x] = ' '; r.st[x] = 0; }
          } else if (fin === 'J') {
            if (p === '2') { const st = this.st; this.clear(); this.st = st; }
            else for (let y = this.cy; y < this.rows; y++) {
              const r = this.grid[y];
              for (let x = y === this.cy ? this.cx : 0; x < this.cols; x++) { r.ch[x] = ' '; r.st[x] = 0; }
            }
          } else if (fin === 'm') {
            this.sgr(p === '' ? [0] : p.split(';').map(n => +n || 0));
          } else if (fin === 'h' && p === '?1049') {          // alternate screen on: keep the main one
            this.saved = { grid: this.grid, cx: this.cx, cy: this.cy };
            this.clear();
          } else if (fin === 'l' && p === '?1049') {          // and back
            if (this.saved) { this.grid = this.saved.grid; this.cx = this.saved.cx; this.cy = this.saved.cy; this.saved = null; }
            this.st = 0;
          }
          continue;
        }
        if (c === '\r') { this.cx = 0; continue; }
        if (c === '\n') { this.newline(); continue; }
        if (c === '\b') { if (this.cx > 0) this.cx--; continue; }
        if (c === '\t') { this.cx = Math.min(this.cols - 1, (this.cx + 8) & ~7); continue; }
        if (c < ' ') continue;
        if (this.cx >= this.cols) { this.cx = 0; this.newline(); }     // wrap
        const r = this.grid[this.cy];
        r.ch[this.cx] = c; r.st[this.cx] = this.st;
        this.cx++;
      }
    }
    // the text of one row, for searching
    line(y) { return this.grid[y].ch.join('').replace(/\s+$/, ''); }
    text() { const a = []; for (let y = 0; y < this.rows; y++) a.push(this.line(y)); return a.join('\n'); }
  }

  // the look of a style: a one-letter class (see the palettes of the renderers)
  //   '' default, b bold, d dim, r red, g green, y yellow, c cyan, R on red, G on green
  function classOf(st) {
    const bg = bgOf(st), fg = fgOf(st);
    if (bg === 1) return 'R';
    if (bg === 2) return 'G';
    if (fg === 1) return 'r';
    if (fg === 2) return 'g';
    if (fg === 3) return 'y';
    if (fg === 6) return 'c';
    if (st & BOLD) return 'b';
    if (st & DIM) return 'd';
    return '';
  }

  // One row as drawing primitives, on the character grid:
  //   { t: 'text', col, s, cls }   a piece of text without wide gaps
  //   { t: 'bg',   col, n, cls }   a coloured background under n cells
  //   { t: 'rule', col, n, cls }   a horizontal line (box-drawing characters)
  //   { t: 'bar',  col, k, cls }   one sparkline cell, k = 1..8 eighths high
  function prims(row) {
    const out = [], cols = row.ch.length;
    let i = 0;
    while (i < cols) {
      const st = row.st[i];
      let j = i;
      while (j < cols && row.st[j] === st) j++;
      const cls = classOf(st);
      if (cls === 'R' || cls === 'G') out.push({ t: 'bg', col: i, n: j - i, cls });
      let x = i;
      while (x < j) {
        const c = row.ch[x], code = c.codePointAt(0);
        if (c === ' ') { x++; continue; }
        if (code >= 0x2581 && code <= 0x2588) { out.push({ t: 'bar', col: x, k: code - 0x2580, cls }); x++; continue; }
        if (c === '─') {
          let e = x; while (e < j && row.ch[e] === '─') e++;
          out.push({ t: 'rule', col: x, n: e - x, cls }); x = e; continue;
        }
        let e = x, s = '';
        while (e < j) {
          const d = row.ch[e], dc = d.codePointAt(0);
          if (d === '─' || (dc >= 0x2581 && dc <= 0x2588)) break;
          if (d === ' ' && (e + 1 >= j || row.ch[e + 1] === ' ')) break;      // two spaces end a piece
          s += d; e++;
        }
        out.push({ t: 'text', col: x, s, cls });
        x = e;
      }
      i = j;
    }
    return out;
  }

  // Parse an asciinema v2 recording: { cols, rows, title, events: [[seconds, text], ...] }
  function parseCast(text) {
    const lines = text.split('\n').filter(l => l.trim() !== '');
    const head = JSON.parse(lines[0]);
    const events = [];
    for (let i = 1; i < lines.length; i++) {
      const e = JSON.parse(lines[i]);
      if (e[1] === 'o') events.push([e[0], e[2]]);
    }
    return { cols: head.width, rows: head.height, title: head.title || '', events };
  }

  return { Term, classOf, prims, parseCast };
});
