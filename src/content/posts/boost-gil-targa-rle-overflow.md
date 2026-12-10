---
title: "Heap overflow in Boost.GIL's TARGA RLE reader"
date: 2026-12-10
description: "A run-length packet near the end of a .tga image could write past the decoded image buffer. Why a bound checked between packets is not a bound, and how the fix closes it."
tags: [vulnerability, c++, boost, image-parsing]
---

## TL;DR

Boost.GIL's TARGA reader checked the output bound only between RLE packets, never inside one. A crafted RLE-compressed `.tga` file could make the last packet write up to a few hundred bytes past the end of the heap buffer that holds the decoded image, with bytes taken straight from the file. The fix rejects any packet that does not fit in the space left. It was merged in [boostorg/gil#821](https://github.com/boostorg/gil/pull/821).

| | |
|---|---|
| Project | Boost.GIL (io extension, TARGA reader) |
| Affected | Boost 1.92.0 and `develop` before the fix |
| Fixed in | `develop`, commit 1533218 (merged 2026-11-30) |
| Type | CWE-787 Out-of-bounds write (heap) |
| Reference | [issue #819](https://github.com/boostorg/gil/issues/819), [fix #821](https://github.com/boostorg/gil/pull/821) |

## Background

GIL is the Generic Image Library in Boost. Its `io` extension reads and writes BMP, PNG, JPEG, TIFF, PNM, TARGA and a few other formats, and it is header-only, so any program that calls `read_image(..., targa_tag{})` compiles this reader into itself.

A TARGA file has an 18-byte header followed by pixel data. Image type 10 means "true color, run-length encoded". The pixel data is then a sequence of packets, and each packet starts with one byte:

- High bit set: a **run packet**. The low 7 bits plus one give a count from 1 to 128, and one pixel follows. That pixel is repeated count times.
- High bit clear: a **raw packet**. The low 7 bits plus one give a count, and that many pixels follow, stored as they are.

The decoder's job is to expand these packets into a flat buffer of `width * height * bytes_per_pixel` bytes. The only thing that keeps it inside that buffer is the decoder itself, because the packet counts come from the file and nothing forces them to add up to the image size.

## Finding the bug

I was reading the io extension's readers with one question in mind: where does a length from the file turn into a write? In the TARGA reader the answer was `read_rle_data`, and the loop condition was the only check on the output position. I built a small RLE image whose last packet was longer than the space left, read it with `read_image` under AddressSanitizer, and got a `heap-buffer-overflow` WRITE inside `read_rle_data`. The same code was still on `develop` (143818b), so I reported it as [issue #819](https://github.com/boostorg/gil/issues/819) and sent the fix.

## Root cause

Here is the decoder before the fix, trimmed to the parts that matter:

```cpp title="include/boost/gil/extension/io/targa/detail/read.hpp" {6,18-21,27-29}
targa_depth::type bytes_per_pixel = this->_info._bits_per_pixel / 8;
size_t image_size = this->_info._width * this->_info._height * bytes_per_pixel;
byte_vector_t image_data( image_size );
// ...
for( size_t pixel = 0; pixel < image_size; )
{
    targa_offset::type current_byte = this->_io_dev.read_uint8();

    if( current_byte & 0x80 ) // run length chunk (high bit = 1)
    {
        uint8_t chunk_length = current_byte - 127;
        uint8_t pixel_data[4];
        for( size_t channel = 0; channel < bytes_per_pixel; ++channel )
        {
            pixel_data[channel] = this->_io_dev.read_uint8();
        }

        // Repeat the next pixel chunk_length times
        for( uint8_t i = 0; i < chunk_length; ++i, pixel += bytes_per_pixel )
        {
            memcpy( &image_data[pixel], pixel_data, bytes_per_pixel );
        }
    }
    else // raw chunk
    {
        uint8_t chunk_length = current_byte + 1;
        size_t pixels_written = chunk_length * bytes_per_pixel;
        this->_io_dev.read( &image_data[pixel], pixels_written );
        pixel += pixels_written;
    }
}
```

The outer loop asks "is there still room?" once per packet (line 6). After that, a packet can write as much as its count says:

- In a **run packet** (lines 18–21), the inner loop copies the pixel `chunk_length` times and advances `pixel` each time, but it never looks at `image_size`.
- In a **raw packet** (lines 27–29), `_io_dev.read` copies `pixels_written` bytes from the file directly to `&image_data[pixel]`, again without comparing that span with what is left.

So the check holds at packet boundaries and nowhere else. Take a 1×1 image at 24 bits per pixel: `image_size` is 3. The first packet starts at `pixel = 0`, which passes the loop check. If that packet claims 128 pixels, the decoder writes 384 bytes into a 3-byte buffer.

Two details make this worse than a plain off-by-one:

1. **The attacker controls the size.** The count is 1 to 128 pixels, and the header picks 3 or 4 bytes per pixel. The overflow is the packet span minus the bytes left, so up to 127 pixels × 4 bytes = 508 bytes past the end.
2. **The attacker controls the content.** A raw packet copies its bytes straight from the file. A run packet repeats a pixel that also comes from the file.

`image_data` is a `std::vector`, so all of this lands on the heap right after the vector's storage.

## Reproduction

The bug is reached from the public API with nothing special set up. Any RLE TARGA (image type 10, 24 or 32 bits per pixel) whose last packet is longer than the space left will do. Build with AddressSanitizer and read it:

```cpp
#include <boost/gil.hpp>
#include <boost/gil/extension/io/targa.hpp>

int main(int argc, char** argv)
{
    boost::gil::rgb8_image_t img;
    boost::gil::read_image(argv[1], img, boost::gil::targa_tag{});
}
```

```sh
clang++ -std=c++17 -g -fsanitize=address read_tga.cpp -o read_tga
./read_tga crafted.tga
```

Before the fix, ASan stops with a `heap-buffer-overflow` WRITE in `read_rle_data`. After the fix, `read_image` throws `std::ios_base::failure` with "Run length chunk exceeds image size in targa file." I am not publishing the input file. The description above is enough for a maintainer to write a test, and it does not hand anyone a ready-made file.

## Impact

Any program that decodes untrusted `.tga` files with Boost.GIL is affected: thumbnailers, asset pipelines, image upload handlers. Because the image is decoded before the program ever sees a pixel, the program cannot protect itself by validating the image afterwards.

The attacker chooses both the length (up to about 500 bytes) and the bytes of a heap overflow. That is a strong primitive. Whether it turns into code execution depends on the allocator and on what sits after the buffer in a given program, and I did not try to build an exploit. At minimum, it corrupts the heap and crashes the process.

## The fix

The fix computes the span of each packet before writing and compares it with the bytes still free:

```diff title="include/boost/gil/extension/io/targa/detail/read.hpp"
             if( current_byte & 0x80 ) // run length chunk (high bit = 1)
             {
                 uint8_t chunk_length = current_byte - 127;
+                size_t pixels_written = static_cast< size_t >( chunk_length ) * bytes_per_pixel;
+
+                if( pixels_written > image_size - pixel )
+                {
+                    io_error( "Run length chunk exceeds image size in targa file." );
+                }
+
                 uint8_t pixel_data[4];
@@
                 uint8_t chunk_length = current_byte + 1;
 
                 // Write the next chunk_length pixels directly
-                size_t pixels_written = chunk_length * bytes_per_pixel;
+                size_t pixels_written = static_cast< size_t >( chunk_length ) * bytes_per_pixel;
+
+                if( pixels_written > image_size - pixel )
+                {
+                    io_error( "Raw chunk exceeds image size in targa file." );
+                }
+
                 this->_io_dev.read( &image_data[pixel], pixels_written );
```

A few choices here are deliberate:

- **`image_size - pixel` instead of `pixel + pixels_written > image_size`.** With the check in place, `pixel` never goes above `image_size`, so the subtraction cannot wrap. The addition form is the classic way to write a bounds check that overflows itself.
- **Reject instead of truncate.** A packet that runs past the image means the file is malformed. The reader already throws through `io_error` for other bad headers, so a bad packet fails the same way, and callers already handle that.
- **One check covers both packet types.** The run packet loop and the raw packet `read` now both run only after the full span has been checked.

## Timeline

| Date | Event |
|---|---|
| 2026-11-25 | Reported as [issue #819](https://github.com/boostorg/gil/issues/819) |
| 2026-11-29 | Fix submitted as [PR #821](https://github.com/boostorg/gil/pull/821) |
| 2026-11-30 | Fix merged to `develop` |
| 2026-12-10 | This post |

## Takeaways

The pattern to look for is a decode loop whose condition is the only bound, followed by an inner step that can write more than one unit. RLE, LZ-style back-references and "repeat N times" opcodes all have this shape. The loop condition reads like a bounds check, so it is easy to miss that it only runs between packets.

The same week I found a smaller bug of the same family in GIL's PNM reader, which I wrote up in [Stack overflow in Boost.GIL's PNM ASCII reader](/blog/boost-gil-pnm-ascii-overflow/).

Thanks to the GIL maintainers for the quick review and merge.
