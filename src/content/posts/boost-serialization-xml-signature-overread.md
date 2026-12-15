---
title: "The twin that #257 missed: an out-of-bounds read in Boost.Serialization's XML signature check"
date: 2026-12-15
description: "Boost.Serialization compared the signature in an XML archive with the expected one using as many characters as the archive supplied. A long signature read past the end of the expected string, and a short one was accepted. The same bug had been fixed years earlier one function over."
tags: [bug, c++, boost, deserialization]
---

## TL;DR

When Boost.Serialization opens an XML archive, it checks the `signature` attribute in the header against `"serialization::archive"`. The check used the three-iterator `std::equal`, which reads as many characters of the expected string as the archive provides. A longer signature in the file made it read past the end of the 22-character string literal, and any prefix such as `"serialization"` passed the check. Years ago the same pattern was fixed for XML tag names as issue #257, and this was the copy that fix did not reach. Now both lengths are compared first. Reported as [issue #392](https://github.com/boostorg/serialization/issues/392) and fixed in [#394](https://github.com/boostorg/serialization/pull/394).

| | |
|---|---|
| Project | Boost.Serialization (`src/basic_xml_grammar.ipp`) |
| Affected | `develop` before the fix, Boost 1.92.0 and earlier |
| Fixed in | `develop`, commit ba49f7d (2026-11-26) |
| Type | CWE-125 Out-of-bounds read, CWE-1023 Incomplete comparison |
| Reference | [issue #392](https://github.com/boostorg/serialization/issues/392), [fix #394](https://github.com/boostorg/serialization/pull/394), earlier twin: issue #257 |

## Background

Boost.Serialization saves C++ object graphs to text, binary or XML archives and loads them back. An XML archive starts like this:

```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>
<!DOCTYPE boost_serialization>
<boost_serialization signature="serialization::archive" version="21">
```

`xml_iarchive` parses that header in `basic_xml_grammar<>::init()` before it reads any object. The signature is the library's first line of defence against being handed a file that is not one of its archives at all.

## Finding the bug

I started from the old fix rather than from the code. Issue #257 was an AddressSanitizer report about loading a corrupted XML archive: the end-tag check in `load_end()` compared a tag name from the file with the expected name using `std::equal(first1, last1, first2)`, which walks the second range for as long as the first one lasts. The fix compared the lengths first. A bug like that rarely lives in one place, so I searched the XML code for other `std::equal` calls whose first range came from the file. There was one more, in the signature check.

## Root cause

```cpp title="src/basic_xml_grammar.ipp" {14}
template<class CharType>
void basic_xml_grammar<CharType>::init(IStream & is){
    init_chset();
    if(! my_parse(is, XMLDecl))
        boost::serialization::throw_exception(
            xml_archive_exception(xml_archive_exception::xml_archive_parsing_error)
        );
    // ... DOCTYPE and <boost_serialization> parsed the same way ...
    if(! my_parse(is, SerializationWrapper))
        boost::serialization::throw_exception(
            xml_archive_exception(xml_archive_exception::xml_archive_parsing_error)
        );
    // rv.class_name now holds the signature attribute from the file
    if(! std::equal(rv.class_name.begin(), rv.class_name.end(), BOOST_ARCHIVE_SIGNATURE()))
        boost::serialization::throw_exception(
            archive_exception(archive_exception::invalid_signature)
        );
}
```

`BOOST_ARCHIVE_SIGNATURE()` returns the string literal `"serialization::archive"`: 22 characters and a terminating NUL. The three-iterator `std::equal` compares element by element for the whole length of the first range and assumes that the second range is at least as long. The first range is the attribute from the file. So:

- **Signature longer than 22 characters.** The comparison continues past the NUL into whatever the linker placed after the literal in read-only data. ASan reports a `global-buffer-overflow` READ. The file decides how far the read goes, because the read only stops when a character differs.
- **Signature shorter than 22 characters.** The comparison stops early with "equal", so `"serialization"` or even `"s"` was accepted.

This is the same shape as #257. The tag check in `load_end()` had already been fixed by comparing `strlen(name)` with the size of the parsed name before calling `std::equal`, but the signature check, a few files away, was left as it was.

## Impact

This one is low severity, and the post is about the pattern more than the damage. The over-read is in static data, the bytes read are never copied anywhere, and the only output is whether an exception is thrown. The accepted prefix is a correctness bug: the header check no longer guarantees that the file is a Boost archive.

It still matters for anyone who loads XML archives from outside, because Serialization is often used exactly there, and a sanitizer build of such a service aborts on the first long signature it sees.

## The fix

```diff title="src/basic_xml_grammar.ipp"
-    if(! std::equal(rv.class_name.begin(), rv.class_name.end(), BOOST_ARCHIVE_SIGNATURE()))
+    const char * const signature = BOOST_ARCHIVE_SIGNATURE();
+    if(rv.class_name.size() != std::strlen(signature)
+    || ! std::equal(rv.class_name.begin(), rv.class_name.end(), signature)){
         boost::serialization::throw_exception(
             archive_exception(archive_exception::invalid_signature)
         );
+    }
```

The maintainer also added `test_xml_signature_check`, which checks that the exact signature is accepted and that both a longer and a shorter one are rejected. As the commit message notes, the test can only catch the accepted prefix, because the over-read is invisible without a sanitizer.

In C++14 and later, the four-iterator overload `std::equal(first1, last1, first2, last2)` does the length check for you, and is the safer default whenever one side comes from input.

## Timeline

| Date | Event |
|---|---|
| (years earlier) | Issue #257: the same pattern fixed in `load_end()` |
| 2026-11 | Reported as [issue #392](https://github.com/boostorg/serialization/issues/392) |
| 2026-11-26 | Fix [#394](https://github.com/boostorg/serialization/pull/394) merged to `develop` |
| 2026-12-15 | This post |

## Takeaways

When you read a security fix, search the rest of the code for the pattern it fixed. A fix usually lands where the crash was reported, and its twins stay where nobody has crashed yet. Here, one `grep` for `std::equal` in the XML code was enough.

Thanks to the Boost.Serialization maintainers for the fix and the regression test.
