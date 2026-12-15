---
title: "The bound that covered 20 bytes of 28: an out-of-bounds read in libmodplug's MMCMP unpacker"
date: 2026-12-15
description: "libmodplug checked that a 20-byte MMCMP block header fit in the input, then read the 8-byte sub-block header right after it. A small residual case left after an earlier round of fixes."
tags: [vulnerability, c++, audio, file-parsing]
---

## TL;DR

Before it tries any module format, libmodplug runs every input through `MMCMP_Unpack()`, which handles MMCMP-compressed modules. For each block, the unpacker checked that the 20-byte block header fit in the input, and then read the 8-byte sub-block header that follows it before any check covered those bytes. A block placed at the very end of a crafted file made it read up to 7 bytes past the input buffer. The fix extends the bound to the full 28 bytes. It landed as commit 941008d and closed [issue #113](https://github.com/Konstanty/libmodplug/issues/113).

| | |
|---|---|
| Project | libmodplug (`src/mmcmp.cpp`) |
| Affected | `master` before 941008d, including 0.8.9.2 |
| Fixed in | `master`, commit 941008d (2026-11-26) |
| Type | CWE-125 Out-of-bounds read (heap or caller buffer) |
| Reference | [issue #113](https://github.com/Konstanty/libmodplug/issues/113) |

## Background

libmodplug is a module decoding library used by media players such as VLC and by the optional module support in GStreamer and FFmpeg. MMCMP ("ziRCONia") is an old packer for tracker modules. A packed file has a small header, a table of block offsets, and then the blocks. Each block starts with a 20-byte `MMCMPBLOCK` header (sizes, a checksum, flags) followed by `sub_blk` 8-byte `MMCMPSUBBLOCK` entries that say where the unpacked data goes.

Every buffer passed to `CSoundFile::Create()` goes through `MMCMP_Unpack()` first, so this code sees every file the library is asked to open, whatever its extension.

## Finding the bug

A few weeks earlier another researcher had reported MMCMP bounds problems, and the fix bounded the packed and unpacked data reads to the input. After a fix like that, the interesting question is what the new checks still leave out, so I read the block loop again and listed every read with the check that covers it. One read was older than every check in the loop.

## Root cause

```cpp title="src/mmcmp.cpp" {7,10,15}
for (UINT nBlock=0; nBlock < nblocks; nBlock++)
{
	DWORD dwMemPos = READ_LE32(pblk_table + 4*nBlock);
	MMCMPBLOCK blk;
	MMCMPSUBBLOCK subblk;

	if (dwMemPos >= dwMemLength - 20)
		goto err;
	read_block(&blk, lpMemFile + dwMemPos);
	read_subblock(&subblk, lpMemFile + dwMemPos + 20);

	if (!blk.unpk_size || !blk.pk_size || !blk.sub_blk)
		goto err;
	/* ... */
	if (blk.sub_blk*8 >= dwMemLength - dwMemPos - 20)
		goto err;
```

`dwMemPos` comes from the block table in the file. Line 7 guarantees that the 20-byte block header fits. Line 10 then reads 8 more bytes at `dwMemPos + 20`. The check that would cover the sub-block entries is on line 15, after the read has already happened, and it is there to validate `sub_blk`, not this first read.

So with `dwMemPos = dwMemLength - 21`, the block header fits exactly, and `read_subblock()` reads two little-endian DWORDs starting at the last byte of the input: 7 bytes past the end. The function rejects the file a few lines later, but the read has already happened.

It is a small bug. The values read are only used for checks that then fail, so nothing leaks back to the attacker, and 7 bytes past a buffer rarely cross into unmapped memory. It still shows up as a `heap-buffer-overflow` READ under AddressSanitizer when the caller's buffer is on the heap, and it is exactly the kind of leftover that a fuzzer keeps reporting after a bigger fix.

## Reproduction

Any MMCMP file whose block table points a block 21 bytes before the end of the file will do. Build libmodplug with AddressSanitizer and load the file into a heap buffer with `ModPlug_Load()`. Before the fix, ASan reports a `heap-buffer-overflow` READ while the sub-block header is read. After it, the load fails cleanly.

## The fix

```diff title="src/mmcmp.cpp"
-		if (dwMemPos >= dwMemLength - 20)
+		if (dwMemPos >= dwMemLength - 28)
 			goto err;
 		read_block(&blk, lpMemFile + dwMemPos);
 		read_subblock(&subblk, lpMemFile + dwMemPos + 20);
```

The bound now covers both headers that are read before the next check. `dwMemLength` is at least 256 at this point (shorter inputs are rejected earlier), so the subtraction cannot wrap.

## Timeline

| Date | Event |
|---|---|
| 2026-11-02 | An earlier MMCMP bounds fix (reported by another researcher) |
| 2026-11 | Reported the remaining case as [issue #113](https://github.com/Konstanty/libmodplug/issues/113) |
| 2026-11-26 | Fixed in commit 941008d, issue closed |
| 2026-12-15 | This post |

## Takeaways

A bounds check has to cover everything read before the next bounds check, not just the structure named in the comment next to it. When two fixed-size headers are read back to back, check their combined size once. And after any parser fix, it is worth one more pass over the same loop: the first fix shows where the attacker-controlled offsets are, which makes the remaining gaps easier to see.

Thanks to the libmodplug maintainer for the quick fix.
