---
title: "Two bugs on the play path: heap overflow and a stale pattern index in AdPlug"
date: 2026-12-15
description: "AdPlug's MSC decoder wrote decompressed bytes into a header-sized buffer without checking it was full, and its Protrack base player indexed the track table with an order-list value it never bounds-checked. Both fire during ordinary playback."
tags: [vulnerability, c++, audio, file-parsing]
---

## TL;DR

AdPlug plays dozens of old PC music formats, and most of them run through one base player, `CmodPlayer`. I found two memory-safety bugs on the normal playback path. In the MSC format, `decode_octet()` wrote decompressed bytes into a buffer sized from the file's header without ever checking whether the buffer was full, so a block that expands to more than its declared length overflowed the heap. In `CmodPlayer`, `update()` took a pattern number from the order list and used it to index the track table without checking it against the number of patterns, reading a pointer from outside the array. Both were fixed in [PR #306](https://github.com/adplug/adplug/pull/306).

| | |
|---|---|
| Project | AdPlug (`src/msc.cpp`, `src/protrack.cpp`) |
| Affected | `master` before the fix, 2.3.3 and earlier |
| Fixed in | `master`, merge commit 2d0793e (merged 2026-12-12) |
| Type | CWE-787 Out-of-bounds write (heap), CWE-416 Use after free |
| Reference | [PR #306](https://github.com/adplug/adplug/pull/306) |

## Background

AdPlug is the AdLib / OPL music library used by media players and emulators to play chiptune formats from the DOS era. It recognises a file by trying every format's player in turn, so a single file is handed to many parsers. Many of those formats (AMD, CFF, DMF and others) are `CmodPlayer` subclasses, so a bug in `CmodPlayer` reaches all of them at once.

I built AdPlug with `-fsanitize=address,undefined` and a small harness that mirrors a player: call `CAdPlug::factory()` to load a file, then `rewind(0)`, then `update()` until it returns false. That is the loop any real player runs, so a crash there is reachable with no unusual API use.

## Bug 1: heap overflow in the MSC decoder

An MSC file stores a header with a block count and a `block_len`, then that many compressed blocks. The loader allocates one output buffer of `block_len` bytes and decompresses each block into it:

```cpp title="src/msc.cpp"
block_len = hdr.mh_block_len;   // straight from the file
// ...
raw_data = new u8 [block_len];
```

`decode_octet()` is a small LZ-style decompressor. It produces one output byte per call and appends it:

```cpp title="src/msc.cpp" {6}
// output the octet
if (output != NULL)
    *output = octet;

raw_data [raw_pos++] = octet;
break;
```

`raw_pos` is never compared with `block_len`. The decompressor's output length is driven by the compressed data: literals, and back-references with a length and distance, both read from the block. `block_len` is only the claimed decompressed size. A block whose opcodes expand to more than `block_len` bytes keeps writing past the end of `raw_data`, one byte per call, with decompressed values. Because the distance in a back-reference can point back into what was just written, an attacker has good control over those bytes.

Interestingly, the function already bounds the *read* side: a back-reference that points before the start of the buffer is caught and logged. The write side had no such guard.

The fix stops decoding when the buffer is full:

```diff title="src/msc.cpp"
+    if (raw_pos >= block_len) {
+      AdPlug_LogWrite("error! write past raw_data buffer.\n");
+      return false;
+    }
     raw_data [raw_pos++] = octet;
```

## Bug 2: out-of-bounds pattern index in CmodPlayer

`CmodPlayer` keeps an order list (the sequence of patterns to play) and a 2-D track table `trackord[npats][nchans]`. Each tick, `update()` reads the current order entry and uses it as the first index into that table:

```cpp title="src/protrack.cpp"
pattnr = order[ord];
// ...
if(!(track = trackord[pattnr][chan])) { /* ... */ }
```

`order[ord]` comes from the file. `trackord` has `npats` rows. Nothing checked `pattnr < npats`, so an order list that names a pattern beyond the ones the file actually defined indexed `trackord` out of bounds and dereferenced the pointer found there. Under ASan this showed up as a heap use-after-free READ: the out-of-bounds row pointer happened to be freed memory. Since every `CmodPlayer` format fills the order list from its own file, this is reachable from all of them.

The fix ends the song when the order list points at a pattern that was never allocated:

```diff title="src/protrack.cpp"
 pattnr = order[ord];
+if(pattnr >= npats) {	// order references a pattern that was never allocated
+    songend = 1;
+    return false;
+}
```

Ending the song is the right response: a jump marker in the order list is already handled earlier, so any remaining out-of-range value is simply a broken file.

## Reproduction

Both bugs are reached by loading the file and stepping `update()`, which is what playback does. With an ASan build:

- an MSC file whose first block decompresses to more than its header's `block_len` gives a `heap-buffer-overflow` WRITE in `CmscPlayer::decode_octet`;
- a `CmodPlayer`-based file whose order list names a pattern index at or above `npats` gives an out-of-bounds read in `CmodPlayer::update`.

I ran the project's own `playertest` before and after the fix: 94 of 95 files were unchanged, and the one pre-existing failure (`Silky's MusicV`) fails on unpatched master too, so the fix changes no good file's output. I did not attach the crafted inputs.

## Impact

Any application that plays untrusted AdLib music with AdPlug is affected, which in practice means media players scanning a music folder and game source ports loading mod files. The MSC bug is an attacker-influenced heap overflow; the Protrack bug is an out-of-bounds pointer read that was observed landing on freed memory. I did not develop an exploit; both at minimum corrupt state and crash the player.

## Timeline

| Date | Event |
|---|---|
| 2026-11-30 | Reported and fixed in [PR #306](https://github.com/adplug/adplug/pull/306) |
| 2026-12-12 | PR #306 merged |
| 2026-12-15 | This post |

## Takeaways

A decompressor needs a bound on both ends: this one checked the source window but not the destination, which is the half that writes. And a shared base class is worth auditing precisely because a single missing check there is a bug in every format built on it. The fix for the Protrack bug is three lines, but it closes the same hole in every `CmodPlayer` format at once.

Thanks to the AdPlug maintainers for reviewing and merging the fix.
