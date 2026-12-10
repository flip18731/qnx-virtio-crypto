# vcrypto — candidate A: split-vertex monogram

**Idea.** A "v" made of two flat strokes that meet at the base but never touch. The left half (teal) is the user-space driver, the right half (ink) is the virtio-crypto device. The narrow vertical gap is the queue boundary between them: work crosses it, faults don't. Either half can be restarted and the letter still stands.

**Colours.** Brand teal `#12A594`. Ink `#0B0F14`. Paper `#FFFFFF`. On dark backgrounds, ink becomes `#E6EDF3`.

**Why it fits.** Two shapes, no ornament, consistent 0.45 slope, readable at 16 px. The wordmark is a hand-built monoline path set that reuses the mark's flat-cut "v", so the lockup feels calm, exact and engineered, in line with safety-critical tooling.
