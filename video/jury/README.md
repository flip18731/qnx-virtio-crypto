# Jury cut · devc-vcrypto · 2:36

A silent 2 min 36 s film for the jury: 1920×1080, 30 fps, 4,680 frames, H.264 in MP4,
no audio track. The English voice is recorded separately from `VOICEOVER.md`; the
subtitles in `VOICEOVER.srt` carry the same words at the same times.

Everything here is new. The earlier films in `video/` and their outputs are untouched.

## What is on screen

| Film | Source | How it is shown |
|---|---|---|
| 0:00–0:18 | `evidence/live-run.cast` 61–79 s | real time, two kills of the driver (SIGSEGV, SIGKILL) |
| 0:18–1:08 | `evidence/live-run.cast` 7–57 s | real time, earlier in the same session |
| 1:08–2:28 | `evidence/resilience-recheck.log` | unedited lines with their line numbers |
| 2:28–2:36 | `node tests/check-resilience.cjs evidence/resilience-recheck.log` | run on the host at build time, output at the times it arrived |

The recording is replayed with `video/term.js`, frame by frame at fixed times: nothing is
typed, retimed or rewritten. The band at the top says where each picture comes from and
what to look at. The one drawn picture (1:32–1:37, a stroke per `RECOVER` line) says
so in its source label.

## Build

Needs Node.js 20+ and Google Chrome (headless; H.264 through WebCodecs). No ffmpeg.

```
node video/jury/jury.js still 0.5 2.7 13.6     # preview frames
node video/jury/jury.js render                 # -> video/out/jury/vcrypto-jury-v<N>.mp4
node video/jury/jury.js verify video/out/jury/vcrypto-jury-v<N>.mp4
node video/jury/jury.js thumb                  # -> video/out/jury/thumbnail-v<N>.png
```

`verify` reads the MP4 container in Node, then decodes every frame of the file in Chrome,
exports the review frames listed in `JURY_TIMES` (full size and 960×540), builds a contact
sheet, and looks for black frames, brightness jumps off the planned cuts and one-frame blips.

Each build first runs `node tests/check-live.cjs` and
`node tests/check-resilience.cjs evidence/resilience-recheck.log` and stops if either fails.
It then finds every line and recording time the edit relies on by searching the evidence,
and stops if one has moved. Films and thumbnails are never overwritten: each gets the next
free version number. `shots.json`, `VOICEOVER.md`, `VOICEOVER.srt` and `host-check.json`
are rewritten by every build; `verify` writes `review-<film>.jpg` and `frames/<film>/`.

## Files

- `jury.js` — evidence reader, local server (127.0.0.1 only, fixed routes), Chrome driver,
  writer of `shots.json`, `VOICEOVER.md`, `VOICEOVER.srt`
- `jury.html` — the film: shot list, terminal replay, printout pages, encoder
- `verify.html` — the check of the encoded file
- `mp4.js` — MP4 writer and reader for one H.264 track (constant frame rate, no edit list)
- `cues.js` — the 37 speaker cues
