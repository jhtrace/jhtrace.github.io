---
title: "Stack overflow in Boost.GIL's PNM ASCII reader"
date: 2026-12-10
description: "A sample written as sixteen or more digits overran a 16-byte buffer in GIL's PNM reader. A small bug, but a good example of a tokenizer that trusts the token length."
tags: [vulnerability, c++, boost, image-parsing]
---

## TL;DR

Boost.GIL's reader for ASCII PNM images (P1, P2, P3) copied each number into a fixed `char buf[16]` without checking the index. A sample written as 16 or more digits ran past the buffer, and because the reader object lives on the stack, the extra digits went onto the stack. The fix stops storing digits once the buffer is full. It was merged in [boostorg/gil#822](https://github.com/boostorg/gil/pull/822).

| | |
|---|---|
| Project | Boost.GIL (io extension, PNM reader) |
| Affected | Boost 1.92.0 and `develop` before the fix |
| Fixed in | `develop`, commit a3b5eaf (merged 2026-11-30) |
| Type | CWE-121 Stack-based buffer overflow |
| Reference | [issue #820](https://github.com/boostorg/gil/issues/820), [fix #822](https://github.com/boostorg/gil/pull/822) |

## Background

PNM is the family of very simple Netpbm formats: PBM (bitmap), PGM (gray) and PPM (color). Each has a binary form and an ASCII form. In the ASCII form (`P1`, `P2`, `P3`) every sample is a decimal number separated by whitespace, so a 2×1 gray image can be just:

```text
P2
2 1
255
0 255
```

Because it is plain text, it is easy to produce and easy to get wrong. Nothing in the format limits how many characters a number may have. `0000000000000000000042` is still 42.

## Finding the bug

I found this one while going through GIL's image readers after the [TARGA RLE overflow](/blog/boost-gil-targa-rle-overflow/). In a text parser, the first thing to check is how tokens are collected, and here they were collected into a fixed array with a bare `k++`. A P2 image whose only sample was a long run of digits, read with `read_image(..., pnm_tag{})` under AddressSanitizer, confirmed it as a `stack-buffer-overflow`. I reported it as [issue #820](https://github.com/boostorg/gil/issues/820).

## Root cause

The reader parses one row at a time. For each sample it reads characters until a digit run ends:

```cpp title="include/boost/gil/extension/io/pnm/detail/read.hpp" {9}
for( uint32_t x = 0; x < this->_scanline_length; ++x )
{
    for( uint32_t k = 0; ; )
    {
        int ch = this->_io_dev.getc_unchecked();

        if( isdigit( ch ))
        {
            buf[ k++ ] = static_cast< char >( ch );
        }
        else if( k )
        {
            buf[ k ] = 0;
            break;
        }
        else if( ch == EOF || !isspace( ch ))
        {
            return;
        }
    }

    if( process )
    {
        int value = atoi( buf );
        // ...
    }
}
```

`buf` is a data member of the reader:

```cpp title="include/boost/gil/extension/io/pnm/detail/read.hpp"
private:

    char buf[16];

};
```

Line 9 writes `buf[k]` and increments `k` for every digit, with no upper limit. The `buf[k] = 0` that ends the token is one more write. So:

- 15 digits use `buf[0..14]` plus the terminator at `buf[15]`. That is the most that fits.
- 16 digits put the terminator at `buf[16]`, one byte past the end.
- N digits write N + 1 bytes, for any N the file chooses.

`read_image` creates the reader as a local object, and `buf` is its last member. Writes past `buf` therefore leave the object and go into the caller's stack frame, which is why AddressSanitizer reports it as a stack overflow and not a heap overflow.

## Reproduction

Any ASCII PNM with a sample longer than 15 digits reaches it through the public API:

```cpp
#include <boost/gil.hpp>
#include <boost/gil/extension/io/pnm.hpp>

int main(int argc, char** argv)
{
    boost::gil::gray8_image_t img;
    boost::gil::read_image(argv[1], img, boost::gil::pnm_tag{});
}
```

```sh
clang++ -std=c++17 -g -fsanitize=address read_pnm.cpp -o read_pnm
./read_pnm long-sample.pgm
```

Before the fix, ASan reports a `stack-buffer-overflow` WRITE in `read_text_row`. After the fix, the image loads and the over-long sample is read from its first 15 digits.

## Impact

The length of the overflow is fully controlled by the file, but the content is not. Only the bytes `0x30` to `0x39` (`'0'` to `'9'`) can be written, followed by one zero byte. That rules out writing a useful pointer directly. It does not make the bug harmless: a long enough run overwrites the saved registers and the return address with digits, so the process crashes when the function returns, and a stack protector, where one is enabled, aborts the process instead. Any service that decodes untrusted PNM files with GIL can be crashed with a file of a few dozen bytes.

So the honest rating is a reliable denial of service with a constrained write, not an easy code execution bug.

## The fix

The fix keeps reading the digit run but stops storing it once the buffer is full:

```diff title="include/boost/gil/extension/io/pnm/detail/read.hpp"
                 if( isdigit( ch ))
                 {
-                    buf[ k++ ] = static_cast< char >( ch );
+                    // Leave room for the null terminator; drop excess digits.
+                    if( k < sizeof( buf ) - 1 )
+                    {
+                        buf[ k++ ] = static_cast< char >( ch );
+                    }
                 }
```

Why this shape:

- **`sizeof( buf ) - 1`** keeps one byte for the terminator, so `buf[k] = 0` is always in bounds. Using `sizeof` instead of `15` means the check stays right if someone resizes the buffer.
- **Keep consuming the run.** If the loop stopped at 15 digits, the rest of the run would be read as the next sample, and one long number would shift every pixel after it. Dropping the extra digits keeps the parser in step with the file.
- **No valid file is affected.** PNM sample values are at most 65535, which is five digits. Only padded or malicious input has more than 15.

One thing I would still change: a 15-digit value is far outside the range of `int`, and `atoi` does not report that. The memory bug is fixed, but parsing with `strtol` and rejecting values above `max_value` would make the reader stricter about input that can only be malformed. That is a separate change from the security fix, so I kept the PR small.

## Timeline

| Date | Event |
|---|---|
| 2026-11-25 | Reported as [issue #820](https://github.com/boostorg/gil/issues/820) |
| 2026-11-29 | Fix submitted as [PR #822](https://github.com/boostorg/gil/pull/822) |
| 2026-11-30 | Fix merged to `develop` |
| 2026-12-10 | This post |

## Takeaways

When a tokenizer copies a token into a fixed buffer, the token length comes from the input, so it needs its own bound, separate from any limit on the token's value. "A pixel value is at most 65535" says nothing about how many characters the file may use to write it.

Thanks to the GIL maintainers for reviewing and merging both fixes together.
