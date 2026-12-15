// SPDX-License-Identifier: Apache-2.0
// The voice-over of the jury cut, as the speaker will read it (video/jury/README.md).
// Times are seconds from the first frame. '|' is a line break in the SRT file only.
// The film carries no sound; these cues become VOICEOVER.md and VOICEOVER.srt.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.CUES = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  const t = s => { const m = /^(\d+):(\d+)\.(\d+)$/.exec(s); return +m[1] * 60 + +m[2] + +m[3] / 100; };
  const raw = `
00:00.35 00:02.25 Watch the driver PID.
00:02.80 00:06.25 I just crashed it|with two clients running.
00:06.98 00:09.23 And killed its replacement.
00:09.50 00:12.25 My supervisor starts a third process.
00:12.70 00:15.20 Both clients finish. Zero failures.
00:15.51 00:17.92 I never restarted either app.
00:18.50 00:23.05 I built this virtio crypto driver|for QNX Eight.
00:23.40 00:28.70 It's a separate process.|After startup, it keeps one ability.
00:29.55 00:33.50 Three interfaces reach|that same virtual device.
00:34.10 00:39.60 Existing qcrypto apps can use it|with a configuration change.
00:40.15 00:43.00 Here's a client I didn't write.
00:43.30 00:46.60 That's stock OpenSSL|encrypting three mebibytes.
00:47.00 00:50.60 The result matches software,|byte for byte.
00:51.20 00:54.20 Watch the priority column.
00:54.40 00:58.62 Priority fifty in.|Priority fifty on the driver thread.
00:59.00 01:03.75 QNX passes the caller's priority|to the thread handling its request.
01:04.10 01:07.97 I checked it at thirty and seven, too.
01:08.50 01:12.93 During a vehicle update,|a crash is easy to spot.
01:13.30 01:18.10 What if the device reports success|but returns the wrong bytes?
01:18.58 01:22.65 I tried a four-mebibyte test update|on Arm.
01:23.00 01:26.55 Both devices run in software|inside one emulator.
01:26.88 01:31.74 I made A's driver exit after computing,|before it could reply.
01:32.00 01:36.30 A script restarted it a hundred times.
01:37.42 01:40.16 Watch chunk one oh five.
01:40.52 01:44.25 My test flipped one bit|in B's reply.
01:44.65 01:47.88 See that zero?|It still means success.
01:48.26 01:52.58 My installer checks each chunk|against an authenticated digest.
01:52.89 01:56.50 A software check caught B's error.
01:56.93 02:00.40 The installer isolated B.|A recomputed the chunk.
02:00.90 02:04.34 Same installer PID.|All chunks verified.
02:04.60 02:08.85 It read back the whole file|before replacing the original.
02:09.30 02:11.65 The two hashes match.
02:12.45 02:16.80 What if both devices|make exactly the same mistake?
02:17.12 02:21.41 I tried that too.|They agreed. The digest didn't.
02:21.76 02:24.12 The installer refused the update.
02:24.35 02:27.44 That's the old file's hash, unchanged.
02:28.30 02:33.55 You can check both decisions|with this one command.`;
  return raw.trim().split('\n').map((l, i) => {
    const [, a, b, text] = /^(\S+) (\S+) (.+)$/.exec(l.trim());
    return { n: i + 1, from: t(a), to: t(b), text };
  });
});
