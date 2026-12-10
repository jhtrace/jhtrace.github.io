---
title: "Unbounded recursion in python-registry's RI subkey lists"
date: 2026-12-10
description: "A registry hive whose index-root list points back at itself made python-registry recurse until RecursionError. A look at the hive format, the bug, and why the fix became a whitelist."
tags: [bug, python, windows-registry, forensics]
---

## TL;DR

python-registry followed every entry of an `ri` (index root) subkey list without checking what it pointed to. A crafted hive with an `ri` list that points at itself, or two `ri` lists that point at each other, made `subkeys()` recurse until Python raised `RecursionError`. An `ri` entry pointing at a key instead of a list raised `AttributeError`. After the fix, all three cases raise the library's own `ParseException`. It was merged in [williballenthin/python-registry#115](https://github.com/williballenthin/python-registry/pull/115).

| | |
|---|---|
| Project | python-registry |
| Affected | `master` before the fix |
| Fixed in | merge commit d94edcb (2026-11-24) |
| Type | CWE-674 Uncontrolled recursion |
| Reference | [issue #114](https://github.com/williballenthin/python-registry/issues/114), [fix #115](https://github.com/williballenthin/python-registry/pull/115) |

## Background

python-registry is a pure Python parser for Windows registry hive files (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT` and so on). It is old and widely used in forensics, where it reads hives taken from machines that may well be hostile.

A hive is a header followed by **hbins**, and each hbin is split into **cells**. Each cell holds one record, marked by a two-letter signature:

- `nk` is a key. It stores a subkey count and a pointer to its subkey list.
- `li`, `lf`, `lh` are **leaf lists**: arrays of pointers to `nk` cells.
- `ri` is an **index root**: an array of pointers to leaf lists, used when a key has too many subkeys for one list.

The important rule is that an `ri` list is exactly one level of indirection. Its entries point to `li`/`lf`/`lh` lists, and those point to keys. Windows never writes an `ri` that points to another `ri`. That rule is the only thing that keeps the walk finite, and the parser did not enforce it.

## Finding the bug

Parsers that follow pointers inside a file are worth checking for loops: whenever a structure can refer to another structure by offset, a malicious file can make it refer to itself. In python-registry the walk over subkeys is a chain of generators, so I looked at what each step accepted as its next node. `RIRecord.keys()` accepted anything.

## Root cause

Before the fix, `RIRecord.keys()` looked like this:

```python title="Registry/RegistryParse.py" {10}
def keys(self):
    """
    A generator that yields the NKRecords referenced by this list.
    """
    key_index = 0x4
    for _ in range(0, self._keys_len()):
        key_offset = self.abs_offset_from_hbin_offset(self.unpack_dword(key_index))
        d = HBINCell(self._buf, key_offset, self)
        try:
            for k in d.child().keys():
                yield k
        except RegistryStructureDoesNotExist:
            raise ParseException("Unsupported subkey list encountered.")
        key_index += 4
```

`d.child()` looks at the cell's signature and returns the matching record class. For `ri` it returns another `RIRecord`. Line 10 then calls `.keys()` on whatever came back, so:

1. **`ri` → itself.** `keys()` creates an `RIRecord` for the same cell and calls its `keys()`, which does the same again. Each level is a new generator frame plus a few constructor frames, so the stack grows until Python stops it with `RecursionError`.
2. **`ri` → `ri` → first `ri`.** The same loop, with a period of two.
3. **`ri` → `nk`.** `child()` returns an `NKRecord`, which has no `keys()` method, so the call fails with `AttributeError`.

None of these is a memory safety problem: this is Python, and the interpreter's recursion limit stops case 1 before the C stack runs out. The problem is the **error contract**. A tool that parses hives expects malformed input to raise `ParseException` and wraps its calls accordingly. `RecursionError` and `AttributeError` escape that handling, so one bad hive can stop a whole batch job instead of being logged and skipped. A `RecursionError` that is raised deep inside a generator chain is also slow and noisy to unwind.

## Reproduction

The PR adds three committed test hives. Each is 8 KB: a header, one hbin, a root `nk` with one subkey, and the `ri` cell or cells. On the code before the fix:

```text title="before the fix"
ri-self-reference.hive    RecursionError  maximum recursion depth exceeded
ri-mutual-reference.hive  RecursionError  maximum recursion depth exceeded
ri-points-to-nk.hive      AttributeError  'NKRecord' object has no attribute 'keys'
```

The `RecursionError` traceback is the same three frames over and over:

```text
  File "Registry/RegistryParse.py", line 654, in child
    return RIRecord(self._buf, self.data_offset(), self)
  File "Registry/RegistryParse.py", line 1330, in __init__
    super(RIRecord, self).__init__(buf, offset, parent)
  ...
RecursionError: maximum recursion depth exceeded
```

And with the fix:

```text title="after the fix"
ri-self-reference.hive    ParseException  Unexpected record in RI subkey list at 0x1084
ri-mutual-reference.hive  ParseException  Unexpected record in RI subkey list at 0x1094
ri-points-to-nk.hive      ParseException  Unexpected record in RI subkey list at 0x1024
```

To run the regression tests from a checkout of the project:

```sh
PYTHONPATH=. python -m unittest discover -s tests -p 'test_ri_cycle.py' -v
```

## Impact

A crafted hive makes python-registry raise an exception that callers do not expect. In tools that only catch `ParseException`, that is a denial of service for the whole run. There is no memory corruption and no code execution. It matters mostly for forensic and triage pipelines that parse hives from untrusted or compromised machines, which is exactly where python-registry is used.

## The fix

The first version of the patch rejected only `ri` → `ri`. That stopped the recursion, but the `ri` → `nk` case still raised `AttributeError`, so the second commit turned the check into a whitelist:

```diff title="Registry/RegistryParse.py"
             try:
-                for k in d.child().keys():
+                l = d.child()
+
+                # An ri list may only point to li/lf/lh lists. Following a nested
+                # ri list could recurse forever on a list that points back to itself,
+                # and any other record type has no keys() to follow.
+                if not isinstance(l, DirectSubkeyList):
+                    raise ParseException("Unexpected record in RI subkey list at 0x%x" % (l.offset()))
+
+                for k in l.keys():
                     yield k
```

`DirectSubkeyList` is the existing base class of `LIRecord`, `LFRecord` and `LHRecord`. Allowing only that class does two things at once:

- **It removes the cycle.** A leaf list's `keys()` returns `nk` records and never follows another list, so once `ri` may only point at leaves, the walk has a fixed depth of two. No visited set is needed because a loop can no longer be built.
- **It fails closed.** Any record that is not a leaf list (`nk`, `vk`, `sk`, data) now raises `ParseException`, including types nobody thought of when writing the check.

A blacklist (`isinstance(l, RIRecord)`) answers "what is dangerous?". A whitelist answers "what is valid?", and the format spec already answers that question.

During review I was asked to commit the test inputs as files instead of building them in memory inside the test, so they can be inspected and opened with other tools. The final PR has the three hives under `testing/reg_samples/ri_cycle/`, a README with their layout, offsets and SHA-256 hashes, and tests that check the hash before parsing so the bytes cannot drift.

## Timeline

| Date | Event |
|---|---|
| 2026-11 | Reported as [issue #114](https://github.com/williballenthin/python-registry/issues/114) |
| 2026-11-24 | Fix and regression test submitted as [PR #115](https://github.com/williballenthin/python-registry/pull/115) |
| 2026-11-24 | Whitelist and committed test hives added after review, PR merged |
| 2026-12-10 | This post |

## Takeaways

If a format can point from one record to another, ask what stops a cycle. Often the answer is a rule in the spec ("index roots point only to leaves"), and enforcing that rule as a whitelist is both simpler and stronger than tracking visited offsets.

Thanks to Willi Ballenthin for the review and the merge on the same day.
