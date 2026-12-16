---
title: "Moving vcpkg's uni-algo port to a maintained fork"
date: 2026-12-10
description: "Not a vulnerability this time: what it took to move a vcpkg port from an inactive upstream to a fork, and the Windows linking bug that the review turned up."
tags: [packaging, c++, vcpkg, unicode, windows]
---

## TL;DR

uni-algo is a C++ Unicode library whose original repository has had no commits or releases since January 2024, so it was stuck on Unicode 15.1. I maintain a fork that brings it to Unicode 18.0 with new features and fixes, and [microsoft/vcpkg#55437](https://github.com/microsoft/vcpkg/pull/55437) moved the vcpkg port to that fork at version 1.7.0. Review found three problems: an outdated Unicode data license, a Windows linking failure, and CRLF line endings. Instead of working around them in the port, I fixed the first two in the library itself and released 1.7.0, so the port stays a plain build with no patches.

| | |
|---|---|
| Project | vcpkg, port `uni-algo` |
| Change | 1.2.0 (original repo) → 1.7.0 (maintained fork) |
| Merged | 2026-12-03 |
| Kind | Packaging |
| Reference | [PR #55437](https://github.com/microsoft/vcpkg/pull/55437) |

## Background

vcpkg is Microsoft's C and C++ package manager. Each library has a **port**: a `vcpkg.json` manifest with the version, license and dependencies, and a `portfile.cmake` that downloads the source at a fixed hash, builds it and installs it. Users get whatever the port builds, so a port is only as good as the code it points at.

uni-algo implements Unicode algorithms: UTF conversion, normalization, case mapping, comparison and collation, and segmentation into grapheme clusters and words. Unicode publishes a new version every year, and each version changes the data tables. A Unicode library that stops getting updates is not just missing features. It gives wrong answers for new characters and emoji.

## The problem

The vcpkg port still pointed at the original repository at 1.2.0. Upstream had been quiet for almost three years, I asked the original maintainer about the project's status, and there was no reply. Meanwhile the fork had:

- Unicode 18.0.0 data (from 15.1.0), including the GB9c grapheme rule change and full case mapping above U+FFFF.
- Fixes for script extensions, word cursors, comparison of truncated UTF-8, and a build option that did not compile.
- New modules: sentence segmentation, line breaking (UAX #14) and terminal display width.
- SIMD UTF-8 validation and SIMD grapheme segmentation, with sanitizer, fuzzing and install tests in CI.

The vcpkg maintainer guide allows a port to move to a fork when the original component is inactive and the fork is the one that is maintained. That is the case I made in the PR, and I also offered to use a separate port name if the maintainers preferred that.

## The port change

The port itself barely changes: the source repository, the hash, the version and the license.

```diff title="ports/uni-algo/portfile.cmake"
 vcpkg_from_github(
     OUT_SOURCE_PATH SOURCE_PATH
-    REPO uni-algo/uni-algo
+    REPO jhtrace/uni-algo
     REF "v${VERSION}"
-    SHA512 262f02acd5...
+    SHA512 e8dc86fa5b...
     HEAD_REF main
 )
 ...
-vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE.md")
+vcpkg_install_copyright(FILE_LIST
+    "${SOURCE_PATH}/LICENSE.md"
+    "${SOURCE_PATH}/include/uni_algo/impl/data/LICENSE.txt"
+)
```

```diff title="ports/uni-algo/vcpkg.json"
-  "version-semver": "1.2.0",
+  "version-semver": "1.7.0",
   "description": "Unicode Algorithms Implementation",
-  "homepage": "https://github.com/uni-algo/uni-algo",
-  "license": "Unlicense OR MIT",
+  "homepage": "https://github.com/jhtrace/uni-algo",
+  "license": "(Unlicense OR MIT) AND Unicode-3.0",
```

The interesting part is everything the review found around it.

## What the review found

### 1. The data license was out of date

The library's own code is Unlicense or MIT, but the Unicode data tables compiled into it come from the Unicode Character Database, which has its own license. The notice in the repository was still the old one, dated up to 2023, and the port declared only the code license.

**Fix in the library:** replace `include/uni_algo/impl/data/LICENSE.txt` with the Unicode License v3, which is what covers the Unicode 18.0.0 data files. **Fix in the port:** install that file next to the main license and declare it in the SPDX expression: `(Unlicense OR MIT) AND Unicode-3.0`. Anyone who ships a program built with this port now gets an accurate license file.

### 2. Linking without CMake failed on Windows

This was the real bug. Two separate failures were reported when linking a program to the installed library directly, without CMake's `find_package`:

- **Shared build (`x64-windows`):** `LNK2019` unresolved external symbols unless the program defined `UNI_ALGO_DLL_IMPORT` itself. The CMake target adds that define for you, but a plain `cl main.cpp uni-algo.lib` does not.
- **Static build (`x64-windows-static-md`):** a program built in Debug could not link to a Release library, and the other way around.

The second one is subtle. uni-algo has a "safe layer": when `NDEBUG` is not defined, its arrays are bounds-checked wrapper types instead of `std::array`. That is a good idea for header-only use. But the Unicode tables are compiled into the library, and their **type** changed with `NDEBUG`. MSVC encodes a variable's type in its decorated symbol name, so the Debug program asked for a symbol of type "safe array" that the Release library had exported as type `std::array`. On other compilers the names did not include the type, so it linked anyway, and the mismatch went unnoticed. That was technically an ODR violation hiding behind a friendlier linker.

**Fix in the library (1.7.0):**

```cpp title="include/uni_algo/impl/internal_defines.h (simplified)"
#ifdef UNI_ALGO_STATIC_DATA
#define uaix_data_array uaix_array          // header-only: keep the safe arrays
#else
// Data compiled into the library must have the same type in every
// translation unit, so it must not depend on NDEBUG or the safe layer.
#define uaix_data_array(type, var, size) type_data_array<type, size> var
#endif
```

`type_data_array` is always `std::array`, whatever the build settings are. Header-only users keep the checked arrays, because there the data and the code are always compiled together. For the DLL case, `cmake --install` of a shared build now installs a `config.h` that defines `UNI_ALGO_DLL_IMPORT` itself, so the installed headers already match the installed library.

To make sure this stays fixed, CI now installs the library on Linux and Windows (static and shared, Release and Debug) and links a small program to it without CMake, with and without `NDEBUG`.

### 3. CRLF line endings

`portfile.cmake` and `usage` had Windows line endings, and vcpkg's CI rejects that. This was the easy one: convert to LF. It is in the diff above as a whole-file rewrite, which is why the real change looks larger than it is.

## Why fix the library instead of the port

The quick way through the review would have been a patch in the port: add `UNI_ALGO_DLL_IMPORT` to the usage text, tell people to match `NDEBUG`, copy a license file in from somewhere else. All of that works for vcpkg users only, and every other package manager would have to rediscover it. Fixing it in the library meant one release (1.7.0) that every packager gets for free, and the vcpkg port stays a straight build of an upstream tag. [Xmake also merged the same uni-algo 1.7.0 release into its dev package repository](https://github.com/xmake-io/xmake-repo/pull/11455). The Windows linking fixes I made in the library now carry over to both vcpkg and Xmake without separate package patches. Conan Center now publishes the fork as [`jhtrace-uni-algo/1.7.0`](https://conan.io/center/recipes/jhtrace-uni-algo) after [merging the new recipe](https://github.com/conan-io/conan-center-index/pull/31625). Unlike vcpkg, Conan kept the original `uni-algo/1.2.0` recipe under its existing name. The fork still exposes the same CMake target, `uni-algo::uni-algo`. I also submitted the release to MSYS2 and nixpkgs.

## Timeline

| Date | Event |
|---|---|
| 2026-12-02 | PR opened as an update to 1.6.0 |
| 2026-12-03 | Review: data license, Windows linking, line endings |
| 2026-12-03 | uni-algo 1.7.0 released with the fixes, PR updated to 1.7.0 |
| 2026-12-03 | Approved and merged |
| 2026-12-10 | This post |

## Takeaways

- **A package review is a free integration test.** The Windows linking bug existed in the library for every user who linked without CMake. It only showed up because a vcpkg reviewer tried exactly that.
- **If a type depends on a macro, it must not cross a library boundary.** Anything that changes with `NDEBUG` belongs in headers only, never in exported symbols.
- **Fix upstream when you are upstream.** A port patch helps one package manager. A release helps all of them.

Thanks to the vcpkg maintainers for a thorough review and a same-day merge.
