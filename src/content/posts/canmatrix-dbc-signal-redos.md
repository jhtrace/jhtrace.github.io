---
title: "325 bytes, 20 seconds: a polynomial ReDoS in canmatrix's DBC parser"
date: 2026-12-15
description: "One regular expression in canmatrix's DBC loader had five quantifiers that could all eat the same run of spaces. A one-line signal definition with a few hundred spaces and no colon kept a CPU core busy for tens of seconds."
tags: [vulnerability, python, regex, dos]
---

## TL;DR

canmatrix parses `SG_` (signal) lines in DBC files with regular expressions. When the plain pattern did not match, it fell back to a pattern for multiplexed signals that began with `SG_ +(.+?) +(.+?) *:`. On a line made of spaces with no `:`, Python's backtracking engine tries every way of splitting the spaces between those five quantifiers, which grows roughly with the fifth power of the line length. A 325-byte DBC file kept the parser busy for more than 20 seconds. I reported it as [issue #951](https://github.com/ebroecker/canmatrix/issues/951), and another contributor fixed it in [#952](https://github.com/ebroecker/canmatrix/pull/952) by matching the names as `\S+`.

| | |
|---|---|
| Project | canmatrix (`src/canmatrix/formats/dbc.py`) |
| Affected | releases and `development` before the fix |
| Fixed in | `development`, PR #952 (merged 2026-12-05) |
| Type | CWE-1333 Inefficient regular expression complexity |
| Reference | [issue #951](https://github.com/ebroecker/canmatrix/issues/951), [fix #952](https://github.com/ebroecker/canmatrix/pull/952) |

## Background

canmatrix is a Python library and command line tool for CAN bus databases. It converts between DBC, ARXML, KCD, XLSX and other formats, and it is used in automotive test tooling and CI pipelines that process bus definitions from suppliers.

DBC is a line-based text format. A signal looks like this:

```text
 SG_ EngineSpeed : 24|16@1+ (0.125,0) [0|8031.875] "rpm" ECU1
```

A multiplexed signal adds an indicator after the name, such as `M` or `m3`:

```text
 SG_ Mode M : 0|4@1+ (1,0) [0|15] "" ECU1
```

canmatrix tries a pattern for the plain form first and, if that fails, the pattern for the multiplexed form.

## Finding the bug

A regular expression is worth a second look when several quantifiers next to each other can match the same characters. Then a failing match has many ways to fail, and a backtracking engine tries all of them. In the DBC loader, the fallback pattern for multiplexed signals had five such quantifiers in a row, all able to consume spaces. A quick timing loop over growing runs of spaces confirmed it.

## Root cause

```python title="src/canmatrix/formats/dbc.py"
pattern = r"^SG_ +(.+?) +(.+?) *: *(\d+)\|(\d+)@(\d+)([\+|\-]) *\(([0-9.+\-eE]+),([0-9.+\-eE]+)\) *\[([0-9.+\-eE]+)\|([0-9.+\-eE]+)\] +\"(.*)\" +(.*)"
```

Only the beginning matters: `SG_ +(.+?) +(.+?) *:`. Feed it `SG_`, then n spaces, then `x`, and no colon:

- ` +` after `SG_` can take 1 to n spaces,
- `(.+?)` can take any number of the rest, because `.` matches a space,
- ` +` takes some more,
- the second `(.+?)` takes some more,
- ` *` takes whatever is left before `:`.

The match can only succeed at a `:`, and there is none, so the engine has to try every way of cutting the run of spaces into these pieces before it gives up. The number of ways grows polynomially with n, and the order of the polynomial is about the number of quantifiers. On Python 3.13:

| Spaces | Old pattern | New pattern |
|---|---|---|
| 100 | 0.14 s | < 0.001 s |
| 150 | 0.93 s | < 0.001 s |
| 200 | 3.5 s | < 0.001 s |

Doubling the length multiplies the time by about 25, which is close to n⁵. At around 300 spaces, which is what a 325-byte file holds once the `VERSION`, `BU_` and `BO_` lines are added, one line takes more than 20 seconds, and every extra copy of the line adds that again.

The plain-signal pattern tried first did not have this problem, because it matches the name as `(\S+)`, which cannot take spaces.

## Impact

Any service that loads DBC files it did not write is affected: converters behind a web form, CI jobs that check supplier databases, tools that index bus definitions. One small file holds a CPU core for as long as the attacker likes, because the time scales with both the line length and the number of lines. It is a denial of service only. No memory or data is affected.

## The fix

The fix makes the multiplexed pattern match the name and the indicator the same way as the plain pattern does:

```diff title="src/canmatrix/formats/dbc.py"
-pattern = r"^SG_ +(.+?) +(.+?) *: *(\d+)\|..."
+pattern = r"^SG_ +(\S+) +(\S+) *: *(\d+)\|..."
```

With `\S+`, the name and the indicator can no longer contain spaces, so there is only one way to split the run of spaces and the match fails in linear time. Neither a signal name nor a multiplexer indicator can contain spaces in a valid DBC file, so the change does not reject anything that used to be valid. The PR also added a regression test that loads a line with 300 spaces and requires it to finish within a second, and a test for the `M`, `m0` and `m1M` indicators.

A week later, another contributor applied the same reasoning to the rest of the DBC loader in [#963](https://github.com/ebroecker/canmatrix/pull/963), which removed several patterns that backtracked quadratically on long lines without a closing `;`.

## Timeline

| Date | Event |
|---|---|
| 2026-11 | Reported as [issue #951](https://github.com/ebroecker/canmatrix/issues/951) |
| 2026-11-26 | Fix submitted by another contributor as [PR #952](https://github.com/ebroecker/canmatrix/pull/952) |
| 2026-12-05 | PR #952 merged, issue closed |
| 2026-12-11 | Follow-up [#963](https://github.com/ebroecker/canmatrix/pull/963) hardens the other DBC patterns |
| 2026-12-15 | This post |

## Takeaways

For each group in a regular expression, ask what characters it can match, and whether its neighbours can match the same ones. If they can, a failing input made of those characters will make the engine try every split. Matching a token with a character class that excludes its delimiter (`\S+`, `[^"]*`, `[^;]*`) instead of `.+?` usually removes the problem and states the format more precisely too.

Thanks to the canmatrix maintainer, and to the two contributors who turned the report into fixes.
