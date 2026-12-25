# Appendix: `.mb` Binary Format and `.ime` Decompilation Evidence

[中文](format-and-reversing.md) | [English](format-and-reversing.en.md)

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**
>
> **English translation:** The original software is copyrighted by Microsoft Corporation. This repository contains only personal research analysis results and does not provide software downloads.
>
> This document contains only derived structural parameters, address references, and analytical conclusions — it does not include Microsoft executable code or full disassembly dumps.

Analyzed files: `winpho.mb`, `wincha.mb`, `winpho.ime`, `wincha.ime` (SHA-256 and byte sizes in Section 2.3 of `README.en.md`). System version: Windows 95 Simplified Chinese OSR1 (Rev A, kernel `4.00.951`, baseline `4.00.950`). Input method module version: `4.0` (CAB timestamp `1995-12-08`, `LCID 2052` Simplified Chinese). Analysis tools: Ghidra 12.2 via REA 7.2.0 (analysis host: macOS arm64).

## 1. `.mb` Header and Section Descriptors

- Endianness: little-endian (x86 PE target convention); `u32` is a 4-byte unsigned little-endian integer.
- Fixed header length: `0x8C` (140) bytes.

| Offset | Size | Content |
| --- | --- | --- |
| `0x00` | 8 B | ASCII magic `"95.01"` followed by three `\0` bytes (`39 35 2e 30 31 00 00 00`) |
| `0x08` | 4 B × 3 | Three u32 fields, all equal to `1` |
| `0x14` | 4 B | u32 count of section descriptors, always `7` |
| `0x18` | 16 B × 7 | Seven 16-byte section descriptors: `(field0: u32, section_id: u32, start_offset: u32, byte_size: u32)` |
| `0x88` | 4 B | u32 equal to `total_file_bytes + 7` (`0x8E8B9` in WinPho, `0x83BB9` in WinCha) |
| `0x8C` | — | Start of Section 1 (sections are contiguous with no gaps; Section 7 ends exactly at EOF) |

Descriptor invariants (verified across both files):
- `section_id` increments from `1` to `7`.
- For IDs `2..7`, `field0 == start_offset + id - 1` (self-check tag). Example: Section 4 `start = 0xE48`, `id = 4` → `field0 = 0xE4B`.
- For `id == 1`, `field0` equals the total record count in Section 7 (`0x9C8C` = 40,076 for WinPho; `0x984A` = 38,986 for WinCha).

Exact section map:

| ID | Role | WinPho start / size / end | WinCha start / size / end |
| --- | --- | --- | --- |
| 1 | Metadata and key alphabet (184 B) | `0x00008C` / 184 / `0x000144` | `0x00008C` / 184 / `0x000144` |
| 2 | Input method parameter blocks (300 B) | `0x000144` / 300 / `0x000270` | `0x000144` / 300 / `0x000270` |
| 3 | GBK character → Section 4 slot index range table (3,032 B) | `0x000270` / 3,032 / `0x000E48` | `0x000270` / 3,032 / `0x000E48` |
| 4 | Fixed-width full-code string table for single characters (23,940 slots) | `0x000E48` / 143,640 / `0x023F60` | `0x000E48` / 119,700 / `0x01E1DC` |
| 5 | Empty table (0 B, shares start offset with Section 6) | `0x023F60` / 0 / `0x023F60` | `0x01E1DC` / 0 / `0x01E1DC` |
| 6 | Section 7 bucket/group index (first-character groups and offsets) | `0x023F60` / 13,908 / `0x0275B4` | `0x01E1DC` / 5,748 / `0x01F850` |
| 7 | **Main lexicon stream (interleaved single-character and phrase records)** | `0x0275B4` / 422,654 / `0x08E8B2` | `0x01F850` / 410,466 / `0x083BB2` |

## 2. Internal Section Layouts

### Section 1 — Metadata (184 bytes)

- `+0x00`–`+0x7F`: GBK name field zero-padded (`B7 B1 CC E5 D7 A2 D2 F4` = `繁体注音` for WinPho; `繁体仓颉` for WinCha).
- `+0x80`: u16 fixed slot width for codes (`6` for WinPho, `5` for WinCha). Decompiled code uses it as the stride when reading Section 4 slots.
- `+0x82`: u16 number of first-character groups `N` (`41` for WinPho, `26` for WinCha).
- `+0x84`: `N` ASCII bytes listing valid leading key characters (WinPho: `,`, `-`, `.`, `/`, digits `0`–`9`, `;`, and `a`–`z` — 41 in total; WinCha: `a`–`z` — 26 in total). The program reads `0x30` (48) bytes from this offset into global buffer `DAT_10017B10` in `FUN_10004E30`.

### Sections 3 and 4 — Character-to-Full-Code Reverse Lookup

Decompiled functions `FUN_1000A680` and `FUN_1000A850` (addresses `0x1000A680`, `0x1000A850`) reveal the purpose of Sections 3 and 4:

- Section 3:
  - `+0x00`: u32 total slot count `23940` (equals Section 4 byte size divided by slot width).
  - `+0x04`: u32 range entry count `252` (`(252 * 12) + 8 = 3032` bytes — exact Section 3 size).
  - `+0x08`: `252` entries, each 12 bytes: `(base_index: u32, min_val: u32, max_val: u32)`.
- Mapping formula (from `FUN_1000A850` pseudocode): compute big-endian 16-bit integer `v = (byte0 << 8) | byte1` from the two-byte GBK character; find the range with `lo <= v <= hi`; slot index is `idx = base_index - min_val + v`.
- Section 4: `23,940` fixed-width slots (`slot_width` bytes each, strings NUL-padded or NUL-terminated). Non-empty slot count is `13,097` (WinPho) and `13,053` (WinCha), exactly matching the number of unique single characters/symbols in each file.
- Empirical confirmation: `明` (GBK `C3 F7`, `v = 0xC3F7`) maps to a slot containing `"ab"` (WinCha Cangjie code); `吉` (GBK `BC AA`) maps to `"gr"`; `ㄝ` (GBK `A8 DD`) maps to key string `","` in WinPho. This proves Section 4 is a character-indexed table of full single-character codes, used by the IME for character-to-code lookup (e.g. conversion or user-word registration). WinPho full codes carry Zhuyin keys and tone (e.g. `au/6`); WinCha full codes are full Cangjie root strings (e.g. `isbt`, `janl`).

### Section 6 — Bucket Index for Section 7

- `+0x00`: u32 (`32,435` in WinPho, `37,608` in WinCha), read into global `DAT_10017B04`.
- `+0x04`: 128-byte lookup table `map[ascii] -> 0..N-1` group index, loaded into `DAT_10017B40` (e.g. maps ASCII `,` to group 0 in WinPho).
- Followed by two parallel tables of `N` rows, each holding `N+1` u32 values (`4*N + 4` bytes per row). The first u32 of each row is a monotonically increasing base byte offset into Section 7 (`0` for the first row), and the remaining u32s are non-decreasing sub-bucket offsets. The remaining bytes of Section 6 split into two equal-sized blocks of identical byte length, consistent with the two `N`-row index arrays observed in `FUN_10004E30` and indexed by `FUN_10009F80` / `FUN_1000A520`.

### Section 7 — Main Lexicon Stream

Each record:

```text
offset      size        field
0           1           code_len : u8               (length of ASCII key string)
1           code_len    code     : char[code_len]    (every char in Section 1's valid alphabet)
1+code_len  1           text_len : u8               (number of characters n in phrase)
2+code_len  2*n         text     : byte[2*n]         (GBK two-byte sequences; n characters when decoded)
```

- The next record starts immediately at `2 + code_len + 2*n` bytes later.
- Records are ordered by first-character group (matching Section 6) and lexicographically by code. A code shared by multiple phrases has consecutive records; each record's payload is **one complete phrase** (`n >= 2`) or **one single character/symbol** (`n == 1`).
- Important nuance: `text_len` (`n`) is the **character count of that single phrase candidate**, not the number of candidates for that code. In `FUN_1000A160`, the program loops over records, calls `FUN_10009530` to copy a `2*n`-byte string into the candidate string buffer, and appends one entry to the `CANDIDATE_LIST` offset table per record.
- Decompiled evidence:
  - `FUN_1000A520` (`0x1000A520`) stride logic: `iVar5 = iVar5 + bVar2 + 1; iVar5 = iVar5 + (uint)*(byte *)(iVar5 + DAT_10017b0c) * 2 + 1;` — skips `1 + code_len` then `1 + 2*n`.
  - `FUN_10009530` (`0x10009530`): reads count byte `bVar1`, copies `bVar1 * 2` bytes after it, appends `\0`, returns byte length `bVar1 * 2`.
  - `FUN_10009F80` (`0x10009F80`): locates the descriptor with `id == 7`, maps the file view (`MapViewOfFile`), and computes the bucket pointer from Section 7 start plus the indexed offset.

## 3. Function and Export Addresses (`winpho.ime`, Image Base `0x10000000`)

`winpho.ime` exports 19 standard 32-bit Windows 95 IME entry points:
`CandWndProc`, `CompWndProc`, `ImeConfigure`, `ImeConversionList`, `ImeDestroy`, `ImeEnumRegisterWord`, `ImeEscape`, `ImeGetRegisterWordStyle`, `ImeInquire`, `ImeProcessKey`, `ImeRegisterWord`, `ImeSelect`, `ImeSetActiveContext`, `ImeSetCompositionString`, `ImeToAsciiEx`, `ImeUnregisterWord`, `NotifyIME`, `StatusWndProc`, `UIWndProc`.

Key addresses observed via Ghidra decompilation:

| Address (VA) | Symbol / function | Observed behavior |
| --- | --- | --- |
| `0x1000E750` | `ImeInquire` | Populates `IMEINFO` fields (e.g. IMCC buffer size `0xDC8`); version strings in PE resources |
| `0x1000F3D0` | `ImeConversionList` | `param_5 == 1` calls `FUN_1000F0B0` (code → candidates); `param_5 == 2` calls `FUN_1000F300` (reverse lookup branch) |
| `0x100047D0` | `FUN_100047D0` | Initializes input context, opens `.mb` in system directory (`CreateFileA` access `0x80000000`), creates shared file mapping, and calls `.emb` loader |
| `0x10004E30` | `FUN_10004E30` | Scans descriptor IDs from offset `0x1C` with stride 16: finds `id == 1` to read width/`N`/alphabet, and `id == 6` to read bucket index data |
| `0x10005050` | `FUN_10005050` | Builds same-basename `.emb` path in system directory; tries opening read/write (`0xC0000000`) and reads leading 2-byte count; returns `0` (no user dict) if missing or zero bytes |
| `0x10009F80` | `FUN_10009F80` | Finds Section 7 (`id == 7`), computes bucket offset from group map, calls `MapViewOfFile` |
| `0x1000A160` | `FUN_1000A160` | Main lookup routine: `param_2 == 0` scans prefix-matching phrase codes; `param_2 == 1` resolves character via Sections 3/4 first |
| `0x1000A520` | `FUN_1000A520` | Scans matching records in Section 7 within bucket bounds |
| `0x1000A680` | `FUN_1000A680` | Character → code lookup entry (calls `FUN_1000A850` to get slot index, then seeks to Section start + `slot_width * index`) |
| `0x1000A850` | `FUN_1000A850` | Searches the 252 Section 3 triples and computes `base - lo + v` |
| `0x1000E730` | `ImeGetRegisterWordStyle` | Stub returning `0` |
| `0x1000E740` | `ImeEnumRegisterWord` | Stub returning `0` |

REA Evidence IDs recorded during the analysis (for provenance):

- `FUN_10004E30` (Section 1/6 reads): `ev_7faa9cb48d0f15489e2b2cf5a44a0d56a01243b0ec5f3ef5d36bc9210fda729e`
- `FUN_10009F80` (Section 7 mapping): `ev_f5c4d8e846c1922b180d7326a77c8a7b188f3dca490fef394923a81f60df461d`
- `FUN_1000A520` (record scan): `ev_13df37922b19f28a44c755eb42575cf5b35d406add67aae56535029d6039d9bc`
- `FUN_10009530` (copying `2*n` bytes): `ev_3f8e433df7c0af03b6a4a2238b5a4399149bda58894fc7087f6840e58b0867f3`
- `FUN_1000A160` (main lookup): `ev_ebfcd738447c6111ec79ff7cdb7da6fa307958983720522abb448391e1d8edae`
- `FUN_1000A850` (Section 3 mapping): `ev_3e315e5c0c54c00b8425896ef8ecae66259a9d760e66df48414c03a74dca1f37`
- `FUN_10005050` (`.emb` open): `ev_4b271c412f3210c6d6e2667f1b9fba10c20590ff39856e4937590515ca41c4fa`
- `WINCHA.MB` string in `wincha.ime` (`0x10027B4A`): `ev_2ee45e24bf998ba900b7f8e8f7b1345749e13fc9609a06e52ea91a38beeb7277`

## 4. Phrase Code Budget Rule Pseudocode (Author's Summary)

This is our reconstructed model, verified by 100% replay against the phrase stream (not Microsoft's original source code):

```python
def phrase_code(syllable_codes, budget):
    # budget: WinPho = 6, WinCha = 5
    out = []
    total = 0
    for s in syllable_codes:
        remain = budget - total
        if remain <= 0:
            break
        part = s[:remain]
        out.append(part)
        total += len(part)
    return "".join(out)
```

Here `syllable_codes` are the single-character codes of each character in the phrase (Zhuyin codes including tone keys for WinPho; full Cangjie codes for WinCha). For polyphonic characters, a syllable from the character's code list is chosen according to pronunciation in that phrase; when 6-key truncation makes multiple pronunciations produce the identical stored code, we flag the row as non-unique.
