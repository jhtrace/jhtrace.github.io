---
title: "One unmasked byte: a heap out-of-bounds write in libADLMIDI's aftertouch handler"
date: 2026-12-15
description: "MIDI data bytes are 7-bit, but libADLMIDI's sequencer used the note byte of a polyphonic aftertouch event as an index into a 128-entry array without masking it. A crafted MIDI file could write up to 127 bytes past that array, with values it chose."
tags: [vulnerability, c++, audio, midi]
---

## TL;DR

libADLMIDI's shared MIDI sequencer stores the last polyphonic aftertouch value of every note in `reserve_note_att[128]`. When it played a `0xAn` event, it used the note byte from the file as the index without checking that it was below 128. The file parser does not mask data bytes, so a crafted Standard MIDI File could set it to any value up to 255 and write up to 127 bytes past the array, each with a value from the same event. The maintainer fixed it in commit [ef1553d](https://github.com/Wohlstand/libADLMIDI/commit/ef1553de2c8e23abc198e46820903a80d2ffab3e) and synced the fix to the sibling libraries that share the sequencer.

| | |
|---|---|
| Project | libADLMIDI (`src/midiseq/impl/process_impl.hpp`), and the same sequencer in libOPNMIDI, libEDMIDI and SDL-Mixer-X |
| Affected | `master` before ef1553d |
| Fixed in | `master`, commit [ef1553d](https://github.com/Wohlstand/libADLMIDI/commit/ef1553de2c8e23abc198e46820903a80d2ffab3e) (2026-12-01) |
| Type | CWE-787 Out-of-bounds write (heap), CWE-129 Improper validation of array index |
| Reference | reported privately, [fix commit](https://github.com/Wohlstand/libADLMIDI/commit/ef1553de2c8e23abc198e46820903a80d2ffab3e) |

## Background

libADLMIDI plays MIDI files through an emulated OPL3 FM chip, the sound of DOS-era AdLib and Sound Blaster cards. Its sister projects, libOPNMIDI (for the YM2612) and libEDMIDI, do the same for other sound chips, and all of them share one MIDI sequencer, `BW_MidiSequencer`. The libraries are used by game engines and source ports that want authentic FM music, and by the SDL-Mixer-X audio library.

A MIDI channel message is a status byte and one or two data bytes. Status bytes have the high bit set, and data bytes are 7-bit values from 0 to 127. Polyphonic aftertouch (status `0xAn`, where `n` is the channel) carries a note number and a pressure value.

The sequencer keeps per-track state so that it can restore controllers and aftertouch when a song loops. Part of that state is:

```cpp title="src/midiseq/midi_sequencer.hpp"
struct TrackStateSaved
{
    // ...
    //! Reserved note after-touch
    uint8_t reserve_note_att[128];
    //! Reserved channel after-touch
    uint8_t reserve_channel_att;
};
```

## Finding the bug

The rule "data bytes are below 128" belongs to the MIDI specification, not to the bytes in the file. So for a MIDI parser, a quick audit is to find every place that uses a data byte as an array index and check whether something enforces the rule there. In this sequencer, the loop scanner masked the note with `& 0x7F` before storing aftertouch, but the playback path that stores the same value did not. I reported it to the maintainer by email.

## Root cause

The SMF reader copies the data bytes of a channel message straight from the file:

```cpp title="src/midiseq/impl/read_smf_impl.hpp"
midCh = byte & 0x0F, evType = (byte >> 4) & 0x0F;
evt.channel = midCh;
evt.type = evType;
locSize = s_midi_evtSize[evType];
// ...
if(locSize > 0)
    fr.read(evt.data_loc, 1, locSize);
```

Nothing here checks the high bit of the data bytes. Then, at playback time:

```cpp title="src/midiseq/impl/process_impl.hpp" {3}
case MidiEvent::T_NOTETOUCH: // Note touch
    m_interface->rt_noteAfterTouch(m_interface->rtUserData, static_cast<uint8_t>(midCh), evt.data_loc[0], evt.data_loc[1]);
    tk.state.reserve_note_att[evt.data_loc[0]] = evt.data_loc[1];
    return;
```

`evt.data_loc[0]` is the note byte from the file, 0 to 255. With a value from 128 to 255, line 3 writes 1 to 127 bytes past the end of `reserve_note_att`. Both the offset and the byte written (`evt.data_loc[1]`, the pressure) come from the event, so one event writes one chosen byte at one chosen offset, and a file can carry as many such events as it likes.

The array sits inside `MidiTrackState`, and the sequencer keeps those in a heap-allocated array, one per track. The first bytes past the array are the rest of the same track's state. Further out, the write reaches the start of the next track's state, which holds pointers and counters of the durated-notes cache and loop state, or, for the last track, the memory after the allocation.

The loop-scanning code in the same sequencer already did the right thing:

```cpp title="src/midiseq/impl/loop_impl.hpp"
case MidiEvent::T_NOTETOUCH:
    track.state.reserve_note_att[evt.data_loc[0] & 0x7F] = evt.data_loc[1];
    break;
```

So the invariant was known, and one of the two places that write the array enforced it.

## Reproduction

A Standard MIDI File with one track and a single event `A0 FF 41` (aftertouch on channel 0, note 255, pressure 0x41) is enough. Play it with the bundled `adlmidiplay` player or through `adl_openFile()` and `adl_play()` in an AddressSanitizer build, and ASan reports a `heap-buffer-overflow` WRITE of size 1 in `BW_MidiSequencer::handleEvent`. No unusual settings are needed.

## Impact

Any program that plays untrusted MIDI files with one of these libraries is affected. That includes game engines that load music from user-made mods and maps, which is where most MIDI files these libraries see come from. The attacker gets a series of single-byte writes at chosen offsets up to 127 bytes past the array, with chosen values, into structures that hold pointers. I did not build an exploit, but this is a precise primitive, much more controlled than a typical linear overflow.

## The fix

```diff title="src/midiseq/impl/process_impl.hpp"
     case MidiEvent::T_NOTETOUCH: // Note touch
-        m_interface->rt_noteAfterTouch(m_interface->rtUserData, static_cast<uint8_t>(midCh), evt.data_loc[0], evt.data_loc[1]);
-        tk.state.reserve_note_att[evt.data_loc[0]] = evt.data_loc[1];
+        if(evt.data_loc[0] <= 127)
+        {
+            m_interface->rt_noteAfterTouch(m_interface->rtUserData, static_cast<uint8_t>(midCh), evt.data_loc[0], evt.data_loc[1]);
+            tk.state.reserve_note_att[evt.data_loc[0]] = evt.data_loc[1];
+        }
         return;
```

An aftertouch event with an invalid note is now ignored, both for the synthesizer callback and for the saved state. Ignoring is a better choice than masking here: a note of 200 is not "note 72", it is a broken event. The maintainer applied the same change to libOPNMIDI, libEDMIDI and SDL-Mixer-X, and in the following weeks hardened other parts of the sequencer's readers as well.

## Timeline

| Date | Event |
|---|---|
| 2026-12-01 | Fixed in commit [ef1553d](https://github.com/Wohlstand/libADLMIDI/commit/ef1553de2c8e23abc198e46820903a80d2ffab3e) after a private report by email |
| 2026-12 | Fix synced to libOPNMIDI, libEDMIDI and SDL-Mixer-X |
| 2026-12-15 | This post |

## Takeaways

Ranges that a format promises ("data bytes are 7-bit", "channel is 0 to 15", "note is 0 to 127") are only true for files written by honest encoders. When an index comes from such a field, enforce the range where the index is used, or once in the parser for every consumer. And when two code paths write the same array, check that they agree: here the safe and the unsafe version were a few files apart.

Thanks to the maintainer for the fast fix and for carrying it into the other libraries.
