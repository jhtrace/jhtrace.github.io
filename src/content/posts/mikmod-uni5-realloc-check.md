---
title: "A realloc check that counted twice: heap overflow in libmikmod's UNI v5 loader"
date: 2026-12-15
description: "libmikmod's UNI v5 loader grew its sample table when a counter that moved two steps per sample hit the table size. Odd counts never hit it, so the loader wrote past the table; large instruments skipped entries that were later freed."
tags: [vulnerability, c, audio, file-parsing]
---

## TL;DR

The UNI v5 instrument loader in libmikmod grew its sample table when `of.numsmp + u` reached the table size. Both terms go up by one per sample, so the sum moves two at a time and can step over the size. With the wrong parity it never matches, and the loader keeps writing sample headers past the end of the heap table. With an instrument of 33 or more samples it matches at the wrong moment, leaves a gap of uninitialized entries, and those garbage pointers are freed later. Both come from one comparison. It was fixed in libmikmod 3.3.17.

| | |
|---|---|
| Project | libmikmod (`loaders/load_uni.c`, `loadinstr5`) |
| Affected | 3.3.16 and every earlier release with the UNI v5 loader |
| Fixed in | 3.3.17 (released 2026-11-28) |
| Type | CWE-787 Out-of-bounds write (heap), CWE-824 Access of uninitialized pointer |
| Reference | [issue #93](https://github.com/sezero/mikmod/issues/93) |

## Background

libmikmod is a module player library: it plays tracker formats like MOD, S3M, XM and IT, and it is still packaged by most Linux distributions. Besides the tracker formats it reads UNI, its own internal module format, in several versions. Version 5 files (`UN05`, and `UN04` with the same layout) store a list of instruments, and every instrument carries a count followed by that many sample headers.

The loader does not know the total number of samples up front, so it keeps a growing table `wh` of `UNISMP05` entries. It starts empty and grows by `UNI_SMPINCR` (64) entries whenever it fills up. A global pointer `s` walks through the table as headers are read.

## Finding the bug

Loaders that grow a buffer while they fill it are worth reading slowly, because the "is it full?" test is the only thing between the write and the heap. Here the test compared a sum of two counters with the capacity, and both counters were advanced by the same `for` statement. That was enough to suspect it. Walking a few small cases by hand showed both failure modes, and I reported them in [issue #93](https://github.com/sezero/mikmod/issues/93) together with a suggested fix.

## Root cause

Here is the loop before the fix:

```c title="libmikmod/loaders/load_uni.c" {1,3,4,9}
for(u=0;u<numsmp;u++,s++,of.numsmp++) {
	/* Allocate more room for sample information if necessary */
	if(of.numsmp+u==wavcnt) {
		wavcnt+=UNI_SMPINCR;
		if(!(wh=(UNISMP05*)MikMod_realloc(wh,wavcnt*sizeof(UNISMP05)))) {
			_mm_errno=MMERR_OUT_OF_MEMORY;
			return 0;
		}
		s=wh+(wavcnt-UNI_SMPINCR);
	}

	s->c2spd    =_mm_read_I_UWORD(modreader);
	/* ... more fields read from the file ... */
	s->samplename=readstring();
	/* ... */
}
```

`of.numsmp` is the number of samples read so far over all instruments, so it is also the index that `s` points at. `u` is the index inside the current instrument. The loop increments both, so the tested value `of.numsmp + u` goes up by 2 every iteration, starting from wherever `of.numsmp` stood when the instrument began. The table is full when `of.numsmp == wavcnt`. The code tests something else.

**Heap overflow.** Take two instruments. The first has 1 sample: at `u = 0`, `of.numsmp + u` is 0, which equals `wavcnt` (0), so the table grows to 64 entries and entry 0 is filled. The second instrument starts with `of.numsmp = 1`, and the tested value is now 1, 3, 5, 7… It is always odd and `wavcnt` is 64, so the check never fires again. The sample count is a byte, so the second instrument can carry 255 headers, and the loader writes them to entries 1 to 255 of a 64-entry table. On a 64-bit build an entry is 40 bytes, so that is about 7.6 KB past the end of the allocation, filled with lengths, loop points and flags straight from the file, plus heap pointers from `readstring()`.

**Uninitialized free.** Now take one instrument with 33 samples. The value reaches 64 at `u = 32`, when only 32 entries have been written. The table grows to 128 entries, but line 9 places `s` at `wh + 64`, not at `wh + 32`. Entries 32 to 63 are never written, and `realloc` does not clear them. The later `loadsmp5()` copies the first `of.numsmp` entries into the real sample array, including the gap, and when the module is freed, `samplename` from those entries is passed to `free()`. That is a free of whatever bytes the allocator left there.

## Reproduction

Both cases are reached by loading the file, before any playback. Build libmikmod with AddressSanitizer and load a crafted `UN05` file through `Player_Load()` or the `mikmod` command line player:

- two instruments with 1 and 255 samples give a `heap-buffer-overflow` WRITE in `loadinstr5`;
- one instrument with 33 samples gives a bad free when the module is released.

I am not publishing the files. The two shapes above are all a test needs.

## Impact

Any program that lets libmikmod open untrusted module files is affected, and libmikmod tries every loader in turn when it guesses a format, so the extension of the file does not protect anything. The overflow is several kilobytes long with mostly attacker-chosen content, and the second bug hands an attacker-influenced pointer to `free()`. I did not try to build an exploit. At minimum, a crafted file reliably corrupts the heap and crashes the player.

## The fix

The maintainer turned my report into a short series of commits, released in 3.3.17:

```diff title="libmikmod/loaders/load_uni.c"
+		if(of.numsmp > 65535-numsmp) goto fail;
+
 		for(u=0;u<numsmp;u++,s++,of.numsmp++) {
 			/* Allocate more room for sample information if necessary */
-			if(of.numsmp+u==wavcnt) {
-				wavcnt+=UNI_SMPINCR;
+			if(of.numsmp==wavcnt) {
+				UWORD incr;
+				if(wavcnt==65535) goto fail;
+				if(wavcnt<65535-UNI_SMPINCR) wavcnt+=UNI_SMPINCR;
+				else wavcnt=65535;
+				incr=wavcnt-of.numsmp;
 				if(!(wh=(UNISMP05*)MikMod_realloc(wh,wavcnt*sizeof(UNISMP05)))) {
 					_mm_errno=MMERR_OUT_OF_MEMORY;
 					return 0;
 				}
-				s=wh+(wavcnt-UNI_SMPINCR);
+				s=wh+(wavcnt-incr);
+				memset(s, 0, incr*sizeof(UNISMP05));
 			}
```

- **The real fix is one token.** The table is full when the write index equals the capacity, so the test is now `of.numsmp == wavcnt`.
- **`wavcnt` is a 16-bit counter.** Adding 64 to it near 65535 would wrap to a tiny size and shrink the table. The new code caps it, and refuses files whose sample total would not fit in 16 bits.
- **New entries are zeroed.** Even if some later path skipped an entry, `samplename` would be `NULL`, and freeing `NULL` is harmless.
- **Every failure path frees the table.** A follow-up commit routed the early returns through one `fail:` label that releases `wh`.

## Timeline

| Date | Event |
|---|---|
| 2026-11-23 | Reported as [issue #93](https://github.com/sezero/mikmod/issues/93) |
| 2026-11-23 | Fix committed and the issue closed the same day |
| 2026-11-25 | Follow-up: free the table on every failure path |
| 2026-11-28 | libmikmod 3.3.17 released with the fix |
| 2026-12-15 | This post |

## Takeaways

When a buffer grows inside a loop, the capacity check has to compare the capacity with the exact index about to be written, and nothing else. A test like `a + b == cap` can be stepped over, and an equality test that is stepped over fails open forever. Writing it as `>=` would have turned this bug into a few wasted reallocations instead of a heap overflow.

Thanks to the libmikmod maintainer for the same-day fix and release.
