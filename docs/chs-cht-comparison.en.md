# Comparison and Lexicon Lineage Analysis of Windows 95 Simplified Chinese (CHS) and Traditional Chinese (CHT) Input Methods

[中文](chs-cht-comparison.md) | [English](chs-cht-comparison.en.md)

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**
>
> **English translation:** The original software is copyrighted by Microsoft Corporation. This repository contains only personal research analysis results and does not provide software downloads.

This document compares the Traditional Chinese input methods and their code tables / lexicons bundled in two Chinese Windows 95 branches:

- **CHS side**: Traditional Zhuyin (`WinPho`, layout `E00B0804`) and Traditional Cangjie (`WinCha`, layout `E00A0804`) bundled in **Simplified Chinese Windows 95**. Two CHS media builds are involved: **CHS RTM CD-ROM (`4.00.950`)** and **CHS OSR1 (Rev A, `4.00.951` kernel) OEM floppy set**.
- **CHT side**: Native Zhuyin (`PHON.IME`, layout `E0010404`) and Cangjie (`CHAJEI.IME`, layout `E0020404`) in **Traditional Chinese Windows 95 RTM CD-ROM (`4.00.950`, LCID `0x0404`)**, plus their shared prediction component (`UNIIME.DLL`).

All findings were cross-checked with direct Python parsing of raw files and Ghidra 12.2 decompilation, and independently audited by a second model (K3.1 Pro) directly from raw binaries. The independent review is archived at [`independent-review-k3-1.md`](independent-review-k3-1.md); every correction from that review has been incorporated into this document.

---

## 1. Media Versions, File Locations, and Build Timeline

### 1.1 Version and File Mapping Across the Three Builds

| Item | CHS RTM CD-ROM | CHS OSR1 (Rev A) OEM Floppies | CHT RTM CD-ROM |
| --- | --- | --- | --- |
| OS branch | Simplified Chinese RTM | Simplified Chinese OSR1 / Win95A (`OEMRevA.INF`) | Traditional Chinese RTM (volume label `WINDOWS95`, LCID `0x0404`) |
| `kernel32.dll` file version | **`4.00.950`** (414,720 bytes) | **`4.00.951`** (413,696 bytes, `SpecialBuild=QFE`) | **`4.00.950`** (413,696 bytes) |
| `kernel32.dll` PE link time (UTC) | `1995-12-02 08:15:22` | `1996-01-20 01:41:06` | `1995-09-17 04:31:11` |
| Zhuyin layout ID / text | `E00B0804` / `繁体注音输入法` | Same as left | `E0010404` / `注音` |
| Zhuyin main binary | `winpho.ime` (140,288 B) | Identical file to CHS RTM | `phon.ime` (113,152 B) |
| Zhuyin `.ime` PE link time (UTC) | **`1995-12-01 15:14:51`** | **Same file (`1995-12-01 15:14:51`)** | **`1995-09-25 22:21:25`** |
| Cangjie layout ID / text | `E00A0804` / `繁体仓颉输入法` | Same as left | `E0020404` / `倉頡` |
| Cangjie main binary | `wincha.ime` (140,288 B) | Identical file to CHS RTM | `chajei.ime` (112,640 B) |
| Cangjie `.ime` PE link time (UTC) | **`1995-12-01 15:35:52`** | **Same file (`1995-12-01 15:35:52`)** | **`1995-09-25 22:27:18`** |
| Code-table / lexicon files | `winpho.mb` (583,858 B), `wincha.mb` (539,570 B) | **Byte-identical SHA-256 to CHS RTM** | Zhuyin: `phon.tbl`, `phonptr.tbl`, `phoncode.tbl`; Cangjie: `a15.tbl`, `a234.tbl`, `acode.tbl`; shared prediction: `lcptr.tbl`, `lcphrase.tbl` |
| Help files destination | `C:\WINDOWS\HELP` (dir `18`) | Same | No dedicated `.hlp` installed by their INF sections |
| Binary/table destination | `C:\WINDOWS\SYSTEM` (dir `11`) | Same | `C:\WINDOWS\SYSTEM` (dir `11`) |
| Version & resource locale | `.ime` `FileVersion`/`ProductVersion` = `4.00.950`, `ime.inf` map `4.0`, resource LCID `2052` (Simplified Chinese); hardcoded copyright string text `1995-1996` (not a build timestamp) | Same as CHS RTM | `FileVersion` `4.00.950`, `ime.inf` map `4.0`, resource locale `1028` (`0x0404` Traditional Chinese) |

Key facts:

1. **All eight Traditional IME files from CHS RTM (`.ime`, `.mb`, `.hlp`, `.cnt`) have SHA-256 hashes byte-identical to those extracted from CHS OSR1 floppies.** Once finalized on 1995-12-01, they were carried over unchanged even when the OSR1 system kernel moved to `4.00.951`.
2. **The CHS Traditional IMEs were linked in the same build batch as CHS's Simplified IMEs.** On CHS RTM, `winabc.ime` linked at `1995-12-01 06:20:53 UTC`, `winpy.ime` at `12:20:51 UTC`, `winpho.ime` at `15:14:51 UTC`, `winsp.ime` at `15:16:06 UTC` (only 1m15s after WinPho), and `winzm.ime` at `15:16:54 UTC`. Thus the CHS Traditional IME binaries were generated in the CHS build pipeline rather than copied from the CHT installer.
3. **Time gap**: CHS `winpho.ime` (`1995-12-01 15:14:51 UTC`) linked **66 days, 16h 53m 26s (~66.70 days)** after CHT `phon.ime` (`1995-09-25 22:21:25 UTC`). PE `TimeDateStamp` measures executable link time; `.mb`/`.tbl` data files carry no internal timestamp fields, so their finalization is bracketed by build waves, CAB pack dates (`1995-12-08` calendar date for both CHS distributions, `1995-11-07` for CHT), and cross-release hash identity.
4. **Bundled doc dates**: CHS RTM `README.TXT` and `SETUP.TXT` headers read **`1995 年 12 月`**; CHT RTM reads October 1995.
5. **ISO container re-mastering dates vs payload dates**: The analyzed CHS RTM ISO (53,575,680 bytes, volume label `WINDOWS95_CHS`, SHA-256 `20af6da194364c4c1668ecbbf40ca26a9e6612534fc406204584358a883f5905`) has ISO9660 file-entry dates of `1998-02-08` and PVD creation date `2009-06-03`, with re-split/re-chained CAB headers. Those are container repackaging artifacts; the compressed `.ime`/`.mb` payloads match the floppy originals byte-for-byte.

---

## 2. Program Architecture, Table Format, and Lexicon Mechanism Comparison

| Dimension | CHS WinPho / WinCha | CHT `PHON` / `CHAJEI` |
| --- | --- | --- |
| Framework & credits | Generic table-driven IME framework (`MBIme` / `ImeCompwinime` internal/class names); About dialog credits **`Microsoft 公司、北京中易电子公司合作开发`** (Microsoft + Beijing Zhongyi Electronics) | Microsoft Taiwan **`UNIIME.DLL` (通用輸入法 4.0)** shared framework; both `.ime` modules import its exported prediction API |
| Container format | Proprietary `.mb`: magic `95.01`, header `0x8C`, seven 16-byte descriptors (`field0, id, start, size`); seven contiguous sections; section 5 is empty (0 bytes) | No `.mb`; built-in `.tbl` files are **headerless raw `u16` arrays or fixed-size bit-packed records**. File names and parameters live in `.ime` `RT_RCDATA` resources `0x110` / `0x100` |
| Loading & sharing | Parsed internally by `.ime`; user words via `.emb` with cross-process shared-memory handle duplication | Mapped via `CreateFileMappingA` using **file names as mapping object names**; shared prediction tables mapped by `UNIIME.DLL` |
| Character encoding | **GBK (CP936)** bytes encoding Traditional glyphs (host Simplified code page 936) | **Big5 (CP950)** bytes (native Traditional locale) |
| Code storage | Section 7 records store **ASCII code strings**: `(u8 code_len l, l ASCII bytes, u8 char_count n, 2n GBK bytes)` | **Bit-packed key indices**: Zhuyin 6 bits/key in 3-byte records (4 slots); Cangjie 5 bits/key split across `A15` bucket quotient/remainder and `A234` `u16` bitfields |
| Max key length & key notation | Zhuyin **6-key** budget (41 ASCII Dachen key characters, **1st tone omitted**, tone keys `6`ˊ `3`ˇ `4`ˋ `7`˙); Cangjie **5-key** (`a`–`z`, roots `a`日…`w`田, `x`難, `y`卜, `z`Ｚ — `x/y/z` confirmed at code level via VK index table) | Zhuyin **4 slots** (initial/medial/final/tone slots; **explicit `ˉ` for 1st tone**; key indices 1–42 = 37 symbols + 5 tones); Cangjie **1–5 keys** (indices 1–26 → `a`–`z`, `24`=難/`x`, `25`=卜/`y`, `26`=`Ｚ`/`z`) |
| Single-char table size | Zhuyin: **14,143** single-char/symbol records (**13,097** unique strings = 13,060 Han + 37 Zhuyin symbols); Cangjie: **13,053** records (13,053 Han, one code each) | Zhuyin: **14,070** records (`PHONCODE`), **13,083** unique chars (13,046 Han + 37 symbols), 913 polyphonic chars, `bit15` primary flag; Cangjie: **13,168** records (13,168 chars: 13,060 Han + 108 symbols, one code per char) |
| Multi-word lexicon nature | **Code-indexed phrase table** (section 7 holds 25,933 phrase records = **25,909** unique phrases, 2–8 chars; phrase sets of both CHS IMEs are identical) | **No code-indexed phrase table**; phrases live in shared prediction tables `LCPTR.TBL` (4,020 pairs, 4,018 trigger heads) + `LCPHRASE.TBL` (`u16` stream with **end-of-word `bit15=0`**, decoded by OR-ing `0x8000` and byte-swapping to Big5) |
| “Association / prediction” behavior | Both code-to-word input (`词语输入`) and a **`词语联想`** toggle (registry DWORD of same name). When enabled, candidate selection triggers `FUN_10006d30`: `FUN_10006b60` scans **section 7 text prefixes** (longer phrases beginning with the selected text), and `FUN_10009320` scans the `.emb` user-word table (`0x34`-byte records) for text prefixes; up to 10 per page with cursor paging | Called **`相關字詞功能`**. When the committed result is **one 2-byte double-byte character (`param_3 == 2`)**, `FUN_100028c0` (Phon) / `FUN_10002880` (Chajei) calls `UNIIME.DLL!UniSearchPhrasePredictionA(0x3b6, ...)`, binary-searches `LCPTR` by the Big5 code, and extracts **`LCPHRASE` suffix strings `S`** in `[start_i, start_{i+1})` (full combination = `H + S`) |
| Prediction corpus size | No separate prediction table; reuses `.mb` phrase pool (25,909 unique phrases) plus runtime `.emb` | Dedicated tables: **4,018** trigger heads (all Han), **44,624** suffix records, **44,621** unique `(head, suffix)` pairs, 13,395 unique suffix strings, and **3** internal duplicate pairs (`拮据`, `狩獵`, `耽溺`) |
| User dictionary (custom words) | Runtime `.emb` file in system directory (not preinstalled); `ImeEnumRegisterWord` and `ImeGetRegisterWordStyle` are return-0 stubs | External `.tbl` path in registry `"User Dictionary"` (`256`-byte header, fixed-size records, validated by format string `ulTableCount * (4 + cMethodKeySize) + 256` and `uHeaderSize = 256`); `ImeRegisterWord`, `ImeEnumRegisterWord`, `ImeGetRegisterWordStyle` fully implemented |

> Sentinel details on CHT tables: `LCPTR` starts with dummy `(0, 0)` and ends with `(0xFFFF, 61479)` (`61479 × 2 = 122,958` bytes, exact size of `LCPHRASE.TBL`). Decompiled `UniSearchPhrasePredictionA` (`0x7e5a4ca2`) and `FUN_7e5a49c0` (`0x7e5a49c0`) confirm the `[puVar3[1], puVar3[3])` u16 range semantics and the `bit15` word-end marker with 16-bit byte swap.

---

## 3. Cross-Version Lineage Findings

### 3.1 Cangjie Single-Character Table: Strict Subset with 100% Code and Group-Order Match

- CHS has **13,053** unique Han characters, **all contained** in CHT `ACODE.TBL`'s **13,168** characters (CHS-only = **0**).
- **13,053/13,053 (100.00%)** shared characters have **identical Cangjie codes** (both letter codes and root sequences).
- CHS's **12,520** distinct codes all exist in CHT (0 CHS-only codes). For all **12,520** code groups, **both the candidate set and the within-group candidate order match CHT 100% (12,520/12,520)**.
- CHT's **115** extra characters are **7 Han characters** (`墻、嫺、恒、碁、粧、裏、銹`) plus **108** symbols/punctuation/box-drawing characters, accounting for exactly **115** distinct codes (12,635 − 12,520 = 115) that have **zero overlap** with CHS's 12,520 codes — so they neither enter nor alter any existing CHS code group.

### 3.2 Zhuyin Table: Reverse Subset with 99.51% Identical Pronunciation Sets

- CHT's **13,083** unique Zhuyin characters (including 37 Zhuyin symbols) are **all contained** in CHS's **13,097** unique single-character strings (CHT-only = **0**).
- CHS adds **14** characters: 12 rare Big5 characters (`凎、哖、夼、尕、榃、繌、舿、莰、蒏、迉、鞷、韕`) plus `兀` (`U+FA0C`) and `嗀` (`U+FA0D`). Per the independent review correction, their CP950 encodings are **`C94A` and `DDFC`** respectively (both in the CP950/Big5 **user-defined area**, while Unicode `U+FA0C`/`U+FA0D` lie in the CJK Compatibility Ideographs block). This is consistent with a Big5-to-GBK code-page conversion mapping, but codec round-trips alone do not prove the exact production pipeline.
- Comparing pronunciation sets (normalized by making 1st tone `ˉ` explicit) across the **13,083** shared characters:
  - **13,019 (99.51%)** have **identical pronunciation sets**;
  - **13,077 (99.95%)** share **at least one** pronunciation;
  - The **64** non-identical cases split cleanly into **58 strict supersets in CHS** (57 characters with 1 extra reading, `一` with 2 extra readings `ㄧˊ/ㄧˋ`; **0 strict subsets, 0 mixed add/remove**) plus **6 completely disjoint cases** (`摻、窣、胺、蔘、陜、陝`, with `陜`/`陝` swapping `ㄒㄧㄚˊ` and `ㄕㄢˇ` between branches). The extra CHS readings reflect mainland pronunciation-standard conventions (e.g. tone sandhi on `一`, neutral-tone `ㄇㄣ˙` on `們`).
  - CHS first-listed code matches CHT `bit15` primary code for **12,600/13,083 (96.31%)** characters. The independent review confirmed that CHS sections 3/4 reverse-lookup codes equal section-7 first-appearance codes for all 13,097 characters, and CHT `FUN_10009bb5` indeed swaps `bit15` candidates to position 0.

### 3.3 Multi-Word Phrases: Unique CHS Set Equals the First 25,912 Records' Unique Combination Set

- **Zero CHS-only phrases**: all **25,909** unique CHS phrases occur within CHT's **44,621** unique `head + suffix` combinations; their initial characters fall within CHT's **4,018** trigger heads **100%** of the time.
- **Exact prefix boundary (for the unique word-text set only)**:
  - In CHT `LCPTR` head order, **heads 1–1,840 keep all their suffixes**;
  - **Head #1,841 (`逐`) keeps only the first 11 of its 19 suffixes**, ending at **`逐級`** (CHT stream record **#25,912**, ending at `LCPHRASE` u16 index 36,169 / byte offset `0x11A92`), with the next dropped word being `逐字`;
  - **Heads #1,842 (`逕`) through #4,018 (2,177 groups) keep zero suffixes**.
  - Full-stream checks: `0` unique words in records `≤ 25,912` are missing from CHS, and `0` unique combinations in records `> 25,912` appear in CHS.
  - Arithmetic identity: CHT's first 25,912 records contain **3** duplicate pairs (`拮据`, `狩獵`, `耽溺`), giving `25,912 − 3 = 25,909` unique words — exactly CHS's unique phrase count.
- **Multiset relation and duplicate-origin limits (per independent review)**:
  - CHS section 7 has **25,933** phrase records (24 above 25,909). The exact multiset relation is: **`CHS 25,933 records = CHT first 25,912 records + 21 extra duplicate copies`** (24 distinct words appear twice in CHS, including the 3 upstream duplicates).
  - All 24 CHS duplicate pairs sit in **adjacent records (`index diff = 1`) with identical ASCII codes**. However, as the review verified, section 7 is sorted in non-decreasing ASCII code order (0 inversions), so same-code duplicates naturally become adjacent; **adjacency cannot locate which stage produced them**. Two models remain indistinguishable from shipped files: (1) CHS started from the CHT-like 25,912-record prefix and produced 21 extra duplicate copies during generation; or (2) an upstream slice originally had 25,933 entries (24 duplicate pairs), which CHS preserved while CHT's table builder dropped 21 of those duplicate copies (making CHT observed sequence #25,912 correspond to upstream undeduplicated #25,933). Hence “3 pairs directly inherited, 21 compiler-generated” is **not** asserted as proven.
- **Length distributions of unique sets**: the 25,909 shared unique phrases distribute as `{2: 19265, 3: 3367, 4: 3061, 5: 133, 6: 53, 7: 23, 8: 7}` (recomputed directly via `Counter(len(w) for w in unique_set)`); the 18,712 CHT-only unique combinations distribute as `{2: 14314, 3: 2372, 4: 1907, 5: 81, 6: 23, 7: 13, 8: 2}`, and the two sum exactly to CHT's 44,621 unique combinations.

### 3.4 Program Shells and Directionality (Rigorous Scope)

- **Two distinct IME shells**: CHS uses the Microsoft–Zhongyi `MBIme` table-driven framework (`.mb`, GBK, `.emb`), whereas CHT uses Microsoft Taiwan's `UNIIME` framework (`.tbl` arrays, `UNIIME.DLL` prediction). Their multi-word engines work on fundamentally different data structures.
- **Proper reading of `.text` 16-byte chunk sampling**: sampling 16-byte windows at 4-byte stride, CHS `winpho.ime` vs CHT `phon.ime` share **5** chunks (**`5/20,409 ≈ 0.0245%`**); CHS `wincha.ime` vs CHT `chajei.ime` share **4** chunks (**`4/20,422 ≈ 0.0196%`** — the earlier draft mistakenly used CHT's set size 19,250 as denominator, corrected here). Using every byte offset instead yields intersections of 6 and 7, showing sampling sensitivity. This demonstrates the shipped binaries are **not identical machine code merely re-tabled**, and together with decompilation supports **different program frameworks** — it does **not** prove “zero source-level sharing,” and no random baseline was established.
- **Directionality conclusion (per review)**: what is strictly proven by shipped files is **“CHS's unique phrase set equals the unique combination set of the first 25,912 records of CHT's ordered prediction stream,”** plus strict subset/order invariants on the single-character tables. Combined with CHT's earlier PE link timestamps (1995-09-25 vs 1995-12-01), **“CHS reused existing CHT or common-upstream material and took its leading slice”** is the simpler, more plausible account. However, **parallel generation of both from one common ordered master table (full set for CHT, leading slice for CHS) cannot be ruled out solely from shipped binaries**. CHT's 115 extra complete Cangjie code groups are symmetric under “CHS deleted groups” vs “CHT added groups.” PE link timestamps date executable linking, not lexicon compilation directly.

### Bottom Line

**The two CHS Traditional IMEs and the native CHT IMEs drew their character codes and wordlists from the same underlying master material. CHS took the leading segment of the corresponding ordered prediction stream (unique word set equal to that of the first 25,912 records), re-encoded it into GBK, assigned phrase codes under its budget rule, and packaged it in a `.mb` container on a Zhongyi code-table IME shell. CHT retained the full stream as a per-character suffix-prediction lexicon. The surrounding IME programs belong to two different software frameworks.**

---

## 4. Data Files and Reproduction

Files in `data/chs-cht-compare/`:

- `zhuyin_char_compare.tsv` — per-character Zhuyin code-set comparison across all 13,097 characters in CHS ∪ CHT.
- `cangjie_char_compare.tsv` — per-character Cangjie letter-code and root-sequence comparison across CHT's 13,168 characters.
- `shared_phrases_chs_and_cht_full.txt` — the 25,909 shared unique phrases (equal to CHS's unique phrase set).
- `cht_only_full_combos_not_in_chs.txt` — the 18,712 CHT-only combinations in original CHT stream order.
- `comparison_report.json` — machine-readable statistics, review-adjustment log, hashes, and timestamp metadata.

To reproduce the CHT `.tbl` decoding with your own legally extracted local files (no Microsoft files are included in this repository):

```bash
python3 scripts/decompile_tw_lexicons.py \
  --input-dir /path/to/your/local/cht/tbls \
  --out-dir /path/to/your/local/cht/output
```
