# Reverse Engineering the Traditional Zhuyin / Cangjie Lexicons of Simplified Chinese Windows 95 (WinPho & WinCha)

[中文](README.md) | [English](README.en.md)

A static reverse-engineering and data-decoding study of two Traditional Chinese input methods bundled with early releases of **Simplified Chinese Windows 95**:

- **Traditional Zhuyin (Bopomofo)** input method: internal name **WinPho**, keyboard layout ID **`E00B0804`**
- **Traditional Cangjie** input method: internal name **WinCha**, keyboard layout ID **`E00A0804`**

This repository contains original Python analysis scripts, binary format reverse-engineering notes, and the decoded lexicons exported as plain-text tables (TSV / TXT) and JSON metadata.

---

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**
>
> **English translation:** The original software is copyrighted by Microsoft Corporation. This repository contains only personal research analysis results and does not provide software downloads.

- This repository contains **no Microsoft binary files** (including, without limitation, `.ime`, `.mb`, `.exe`, `.dll`, `.vxd`, `.sys`, `.cab`, `.hlp`, `.cnt`, `.gid`, font files, disk images such as `.img` / `.raw` / `.qcow2` / `.iso`, and archives such as `.zip`).
- It also **does not include original Microsoft `.inf` files** and **provides no download links** to Windows 95 installation media or update floppies.
- The tables in `data/` are text representations produced by our own parsing scripts from media we legally possess, and are published solely as personal reverse-engineering research results. All rights in the original software and underlying proprietary data remain with Microsoft Corporation and their respective owners. Please treat this material as research reference only and comply with applicable laws and regulations.

---

## 1. Exact Windows 95 Version and Dates of the Analyzed Media

Cross-checking PE version resources, binary fixed-version structures, `oemreva.inf`, and floppy filesystem timestamps identifies the media as:

**Windows 95 Simplified Chinese (CHS) OSR1 — “Windows 95 Rev A” (Windows 95A, colloquially “950A” / “950a”) OEM Floppy Set** (1 boot floppy + 24 installation floppies).

| Item | Verified value | Evidence location |
| --- | --- | --- |
| OS release line | Windows 95 OSR1 (Rev A / Win95A) | `OEMRevA.INF` header comment: `included in the "rev a" OEM release of Windows 95`; setup class `OEMRevAInstall` |
| Kernel file version (`kernel32.dll`) | **`FileVersion = 4.00.951`** (binary struct `4.0.0.951`) | `VS_VERSION_INFO` and `VS_FIXEDFILEINFO` (`FileVerLS = 0x3b7` = 951) |
| Kernel product version | `ProductVersion = 4.00.950` (baseline `4.00.950`, i.e. “950A”) | Same resource; `SpecialBuild = QFE` |
| Other updated components | `shell32.dll` / `mspwl32.dll`: `4.00.951`; `vserver.vxd`: `4.00.952`; `vredir.vxd`: `4.00.955` | File version resources and `oemreva.inf` update list |
| Unchanged components | `winver.exe`, `sysdm.cpl`, `krnl386.exe`, `setupx.dll` still report `4.00.950` | File version resources (typical of Windows 95A) |
| Analyzed input method module version | **`4.0`**, resource language `LCID 2052` (Simplified Chinese); `winpho.ime` and `wincha.ime` are PE32 x86 DLLs | `ime.inf` version map (`WINCHA.IME=4.0`, `WINPHO.IME=4.0`) and `.ime` resource sections |
| CAB internal timestamps of analyzed files | **`1995-12-08`** (`08.12.1995`) | `CFFILE` entries in `WIN95_16.CAB` / `WIN95_17.CAB` |
| Kernel compile/link timestamp | **`1996-01-20 01:41:06 UTC`** (`TimeDateStamp = 0x31004832`) | `kernel32.dll` PE header at `e_lfanew + 8` |
| CAB timestamp of most installation files | **`1995-12-08`** | Majority of files in `win95_03.cab` and related CABs |
| DOS directory-entry date on floppy media | **`1995-12-31`** | FAT root directory entries across `Disk00`–`Disk24` (normalized mastering date) |
| `layout.inf` CAB timestamp | **`1996-02-08 19:32:26`** | `layout.inf` inside `precopy1.cab` |
| Bundled document dates | **December 1995** (`1995 年 12 月`) | Headers of `README.TXT` and `SETUP.TXT` on installation floppy #1 |

Historical context: These two input methods used Simplified Chinese IME interfaces to input Traditional Chinese. They shipped in early original Simplified Chinese Windows 95 media. In October 1996, Notice **Diansuan [1996] No. 004** and a companion “product service update” floppy ordered their removal from installed systems — deleting `.ime`, `.mb`, any user-generated `.emb` files and help files, removing layout registry keys, and filtering `layout.inf` to prevent reinstallation from the original media. Later Simplified Chinese releases starting with OSR2 (`4.00.1111`) no longer bundled them.

## 2. Exact File Locations in Original Media and Installed Systems

### 2.1 Installation floppies and CAB archives

| Files | Location in floppy images and CABs | `layout.inf` source disk field | Notes |
| --- | --- | --- | --- |
| `winpho.hlp` (98,445 B), `winpho.cnt` (202 B) | `Disk16.img` (FAT12 root) → `WIN95_16.CAB` | `16` | Help file and content index |
| `wincha.hlp` (88,239 B), `wincha.cnt` (287 B) | `Disk16.img` (FAT12 root) → `WIN95_16.CAB` | `16` | Help file and content index |
| `winpho.ime` (140,288 B), `winpho.mb` (583,858 B) | `Disk16.img` / `Disk17.img` (FAT12 root) → `WIN95_16.CAB`–`WIN95_17.CAB` **multi-part CAB chain** | `17` | `.mb` spans volumes; link CABs 15–18 fully before extraction |
| `wincha.ime` (140,288 B), `wincha.mb` (539,570 B) | Same `WIN95_16.CAB`–`WIN95_17.CAB` multi-part chain | `17` | Same |
| `ime.inf`, `layout.inf` | `precopy1.cab` / `precopy2.cab` in FAT12 root of `Disk02.img` / `Disk03.img` | — | Setup sections cited below; original INF files are **not** redistributed here |

Facts declared by `ime.inf` (summarized, with original line numbers in our reference copy):

- Registry layout entries:
  - `HKLM\System\CurrentControlSet\Control\Keyboard Layouts\E00B0804`: `layout file` = `kbdus.kbd`, `layout text` = `繁体注音输入法` (Traditional Zhuyin IME), `IME file` = `WINPHO.IME`
  - `HKLM\System\CurrentControlSet\Control\Keyboard Layouts\E00A0804`: `layout file` = `kbdus.kbd`, `layout text` = `繁体仓颉输入法` (Traditional Cangjie IME), `IME file` = `WINCHA.IME`
- Copy sections: `[IME_E00B0804]` → `CopyFiles = IME_PHO, IME_PHO_HELP` (copies `WINPHO.IME`, `WINPHO.MB`, `WINPHO.HLP`, `WINPHO.CNT`); `[IME_E00A0804]` → `CopyFiles = IME_CHA, IME_CHA_HELP` (copies `WINCHA.IME`, `WINCHA.MB`, `WINCHA.HLP`, `WINCHA.CNT`).

### 2.2 Installed Windows 95 directory paths

Static decompilation shows the IMEs build file paths using `GetSystemDirectoryA` followed by the `.mb` filename, then open them with `CreateFileA`. On Windows 95 this resolves to the Windows system directory (normally **`C:\WINDOWS\SYSTEM\`**):

- `WINPHO.IME` opens **`C:\WINDOWS\SYSTEM\WINPHO.MB`** (string `"WINPHO.MB"` at VA `0x10027b4a` in `winpho.ime`).
- `WINCHA.IME` opens **`C:\WINDOWS\SYSTEM\WINCHA.MB`** (string `"WINCHA.MB"` at VA `0x10027b4a` in `wincha.ime`).
- `.mb` is opened read-only (`GENERIC_READ = 0x80000000`) and read via `ReadFile` / `SetFilePointer` or memory mapping (`CreateFileMappingA` / `MapViewOfFile`).

**User dictionary (`.emb`) location:** `.emb` files share the base filename of the main table (e.g. `winpho.emb`, `wincha.emb`) and are looked up in the same system directory returned by `GetSystemDirectory`. The `.emb` extension string sits at file offset `0x154e0` in `winpho.ime` and `0x154a0` in `wincha.ime`. Decompiled `FUN_10005050` attempts to open this path read/write (`GENERIC_READ | GENERIC_WRITE = 0xc0000000`) and reads a 2-byte entry count; if missing or zero-length, it is treated as empty. **`.emb` is never shipped in the installation CABs** — it is created only when a user registers custom phrases at runtime.

### 2.3 SHA-256 fingerprints of analyzed originals (for verifying your own copy)

> These files are **not** provided in this repository. Hashes and sizes let you verify that your own legally obtained media match the analyzed samples.

| Filename | Size (bytes) | SHA-256 |
| --- | --- | --- |
| `winpho.ime` | 140,288 | `21dcbe8201cebb218ddee924e0b2357e760a39b174703fcca102de6e675893f9` |
| `winpho.mb` | 583,858 | `74bde2bd520d08a869173f7bff01d5ddec10c60626ec8280ee2f4bfcf9cddc0a` |
| `winpho.hlp` | 98,445 | `f575890f8ef581324d506a27dfdb593804cff281f34346cec5a13976d541c180` |
| `winpho.cnt` | 202 | `ba877522ce1853de3ce49b9667bb39ec3ad29ea2206e1b3451cd397500f05b69` |
| `wincha.ime` | 140,288 | `4901f075bc4859671bedade560999cb80cda9593191dd152b70485ed0dd3a9d2` |
| `wincha.mb` | 539,570 | `a43e13973333d2fffc928a98a7eb7f4200810c2b4239bc8c6394020a635443cc` |
| `wincha.hlp` | 88,239 | `50dbf9dabf19d74d5279b229972d0c0bfdaa4c5e9ada8aa2f374b253880f4d96` |
| `wincha.cnt` | 287 | `0a633718b338442d08ee8d353e3bd2594a7c5f6e6860cd8c82e670be4419d91d` |

## 3. Key Findings

### 3.1 Lexicon sizes (full parse of Section 7)

| Metric | WinPho (`winpho.mb`) | WinCha (`wincha.mb`) |
| --- | --- | --- |
| Total Section 7 records | **40,076** | **38,986** |
| Multi-character phrase records | **25,933** | **25,933** |
| Unique phrases | **25,909** (24 exact duplicate rows in original) | **25,909** (same 24 duplicates) |
| Phrase length range | 2–8 Chinese characters (2-char: 19,285; 3-char: 3,369; 4-char: 3,062; 5-char: 134; 6-char: 53; 7-char: 23; 8-char: 7) | Identical distribution |
| Single-character/symbol records | **14,143** | **13,053** |
| Unique single characters/symbols | **13,097** (37 Zhuyin symbols + 13,060 Han characters; polyphonic characters have multiple codes) | **13,053** (all Han characters, one code each) |
| Distinct codes per unique phrase | **Exactly 1** | **Exactly 1** |

- Both `.mb` files contain the **exact same set of 25,909 unique phrase strings**.
- **Text encoding is GBK (CP936), not Big5**: the phrases are Traditional Chinese characters, but stored as two-byte sequences in the Simplified Chinese system code page. For example, the character `查` is stored as bytes `B2 E9` (GBK).
- Section 7 record layout: `(code_len: u8, code: byte[code_len] ASCII, text_len: u8, text: byte[2*text_len] GBK)`. Parsing sequentially from start to end consumes the exact Section 7 byte length, and the record count matches descriptor 1's `field0` (40,076 / 38,986).

### 3.2 Phrase Code Generation Rule (verified by full-data replay)

**Rule:** Iterate over the characters of the phrase in order, appending the prefix of each character's full single-character code until a fixed key-count budget is reached (or all characters are used):

- **WinPho budget = 6 keys** (width field at Section 1 `+0x80` is 6).
  - Example: `耳邊風` → character codes `耳=-3`, `邊=1u0`, `風=z/` → `-3` + `1u0` + `z` = **`-31u0z`**.
  - Single-character Zhuyin codes encode Bopomofo symbols as ASCII keys on the standard Taiwan (Daqian / E01) keyboard layout, plus tone keys `6`=ˊ (2nd tone), `3`=ˇ (3rd tone), `4`=ˋ (4th tone), `7`=˙ (neutral tone); first tone (level tone) is unmarked. Mapping the stored key string character-by-character to Zhuyin symbols is lossless; our exports also include reconstructed full syllable codes and full Zhuyin readings.
- **WinCha budget = 5 keys** (width field is 5).
  - Example: `昌盛` → codes `昌=aa`, `盛=isbt` → `aa` + `isb` = **`aaisb`**.

Verification results:
- WinPho: **25,933 / 25,933** phrase records satisfy the rule and reconstruct; **23,028** have a uniquely determined syllable sequence, while the rest admit multiple equivalent syllable choices because truncation (6 keys) or polyphonic characters (e.g. `一` having codes `u`, `u4`, `u6`) hide differences. Every row flags this in the `注音唯一` (unique Zhuyin) column.
- WinCha: **25,932 / 25,933** records reconstruct uniquely and exactly. The single exception is `這裏 → yymr`: the variant character `裏` (U+88CF) is not in the WinCha single-character table (only `裡` = `lwg` is), and the original table stores only the first character's code `yymr` (compare `這裡 → yymrl`, where `裡` is in the table). We preserve the original value and annotate the reason.

### 3.3 Zhuyin Key → Bopomofo Symbol Mapping (observed in `winpho.mb`)

| Zhuyin | Key | Zhuyin | Key | Zhuyin | Key | Zhuyin | Key |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ㄅ | `1` | ㄉ | `2` | ㄍ | `e` | ㄐ | `r` |
| ㄆ | `q` | ㄊ | `w` | ㄎ | `d` | ㄑ | `f` |
| ㄇ | `a` | ㄋ | `s` | ㄏ | `c` | ㄒ | `v` |
| ㄈ | `z` | ㄌ | `x` | — | — | — | — |
| ㄓ | `5` | ㄧ | `u` | ㄚ | `8` | ㄢ | `0` |
| ㄔ | `t` | ㄨ | `j` | ㄛ | `i` | ㄣ | `p` |
| ㄕ | `g` | ㄩ | `m` | ㄜ | `k` | ㄤ | `;` |
| ㄖ | `b` | — | — | ㄝ | `,` | ㄥ | `/` |
| ㄗ | `y` | — | — | ㄞ | `9` | ㄦ | `-` |
| ㄘ | `h` | — | — | ㄟ | `o` | — | — |
| ㄙ | `n` | — | — | ㄠ | `l` | — | — |

Tone keys: `6` (ˊ), `3` (ˇ), `4` (ˋ), `7` (˙); first tone is omitted.
The 41-character valid first-key alphabet stored in Section 1 is `,-./0123456789;abcdefghijklmnopqrstuvwxyz`.

### 3.4 Cangjie Key → Root Mapping (observed in `wincha.mb`)

- Codes use letters `a`–`y` (`z` never appears in any of the 38,986 codes; `x` appears inside 402 codes as part of special decompositions).
- Observed main keys: `a`日 (Sun), `b`月 (Moon), `c`金 (Metal), `d`木 (Wood), `e`水 (Water), `f`火 (Fire), `g`土 (Earth), `h`竹 (Bamboo), `i`戈 (Halberd), `j`十 (Ten), `k`大 (Big), `l`中 (Center), `m`一 (One), `n`弓 (Bow), `o`人 (Person), `p`心 (Heart), `q`手 (Hand), `r`口 (Mouth), `s`尸 (Body), `t`廿 (Twenty/grass radical), `u`山 (Mountain), `v`女 (Woman), `w`田 (Field), `y`卜 (Divination).

## 4. Repository Layout

```text
.
├── README.md                        # Chinese documentation (with version, dates, locations, copyright notice)
├── README.en.md                     # This English documentation
├── LICENSE                          # License for our original scripts and written analysis (MIT)
├── NOTICE                           # Third-party (Microsoft) rights notice
├── data/                            # Plain-text analysis outputs (no binaries)
│   ├── shared_words_winpho_wincha.tsv  # 25,909 shared phrases with both WinPho & WinCha codes
│   ├── winpho_words.tsv               # 25,933 WinPho phrase records (incl. original index and Zhuyin reconstruction)
│   ├── winpho_words_unique.tsv        # 25,909 deduplicated WinPho phrases
│   ├── winpho_words.txt               # Deduplicated WinPho phrases (format: code SPACE phrase)
│   ├── winpho_single_chars.tsv        # 14,143 single-char / Zhuyin-symbol records (with same-code rank)
│   ├── winpho_char_codes.tsv          # All codes for each of 13,097 unique single chars/symbols
│   ├── wincha_words.tsv               # 25,933 WinCha phrase records
│   ├── wincha_words_unique.tsv        # 25,909 deduplicated WinCha phrases
│   ├── wincha_words.txt               # Deduplicated WinCha phrases (format: code SPACE phrase)
│   ├── wincha_single_chars.tsv        # 13,053 single-character WinCha codes
│   ├── report.json                    # Machine-readable stats, section offsets, keymaps, SHA-256, Evidence IDs
│   ├── chs-cht-compare/               # Follow-up 1: CHS vs. CHT IME lineage comparison data (plain text)
│   └── sensitive-words/               # Follow-up 2: full-coverage sensitive-word API analysis results (plain text)
├── docs/
│   ├── format-and-reversing.md        # Chinese binary format & decompilation appendix
│   ├── format-and-reversing.en.md     # English binary format & decompilation appendix
│   ├── chs-cht-comparison.md          # CHS vs. CHT IME version, mechanism & lineage comparison (Chinese)
│   ├── chs-cht-comparison.en.md       # CHS vs. CHT IME comparison (English)
│   ├── independent-review-k3-1.md     # Independent second-model (K3.1 Pro) audit report from raw binaries
│   ├── sensitive-words-analysis.md    # Full sensitive-word API analysis report (Chinese)
│   └── sensitive-words-analysis.en.md # Sensitive-word analysis report (English)
└── scripts/
    ├── extract_fat12_cab.py           # Read-only extraction of .cab files from FAT12 floppy images (stdlib only)
    ├── decompile_mb_lexicon.py        # CHS .mb lexicon decoder (with structural assertions & rule replay)
    ├── decompile_tw_lexicons.py       # CHT .tbl and LCPHRASE prediction-table decoder
    └── check_sensitive_api.py         # Resumable budget-guarded sensitive-word API script (key via env var only)
```

All `.tsv` files use **UTF-8 with BOM** so spreadsheet applications such as Microsoft Excel render Traditional Chinese correctly without manual import settings. Column “原表记录索引” (`Original record index`) is the 0-based record position in the Section 7 stream and can be traced directly back to the source binary.

### TSV Column Reference (Chinese headers used in `data/*.tsv`)

| Chinese header in TSV | English meaning |
| --- | --- |
| `序号` | Sequential row number (1-based) |
| `原表记录索引` | Original record index in Section 7 (0-based) |
| `编码(code)` | Raw ASCII key code stored in the `.mb` table |
| `编码逐键注音` / `编码注音` | Character-by-character (lossless) mapping of raw code keys to Zhuyin symbols/tone marks |
| `编码字根对照` | Character-by-character mapping of Cangjie keys to root glyphs (unknown/special keys kept as letters) |
| `词组` / `字符` | Decoded phrase text (GBK → Unicode) / single character |
| `字数` | Number of Chinese characters in the phrase |
| `重建音节码` | Reconstructed full single-character syllable codes for each character (space-separated) |
| `完整注音(推定)` / `对应注音` | Reconstructed full Zhuyin reading (inferred where multiple solutions fit) |
| `注音唯一` | Whether the full Zhuyin syllable sequence is uniquely determined (`是` = yes, `否` = no) |
| `逐字完整仓颉码` | Full single-character Cangjie codes used for each character in the phrase (or explanation for the one exception) |
| `类别` | Category (`注音符号` = Zhuyin symbol, `汉字` = Han character) |
| `同码候选序` | 1-based rank among records sharing the exact same code, in original table order |
| `全部编码(按表序)` | All codes associated with that single character/symbol, separated by ` / `, in table order |

## 5. Reproducing from Your Own Legally Obtained Media

All steps run locally. We do not provide or link to software downloads. You will need your own legally obtained Simplified Chinese Windows 95 OSR1 floppy images, `cabextract` (e.g. via Homebrew on macOS), and Python 3 (standard library only):

```bash
# 1) Extract the multi-part CAB chain from your own FAT12 floppy images into a local working folder outside Git
python3 scripts/extract_fat12_cab.py /path/to/your/Disk15.img /path/to/your/Disk16.img \
    /path/to/your/Disk17.img /path/to/your/Disk18.img --out ./local_work/cabs

# 2) Use cabextract to extract only the two .mb files from the multi-volume chain
cd ./local_work/cabs
cabextract -y -L -F winpho.mb -d ../extracted win95_16.cab
cabextract -y -L -F wincha.mb -d ../extracted win95_16.cab
cd ../..

# 3) Decode the lexicons (the script verifies structure, record counts, and exact byte boundaries)
python3 scripts/decompile_mb_lexicon.py --input-dir ./local_work/extracted --out-dir ./local_work/rebuilt
```

Our `.gitignore` blocks all common Windows binaries, floppy images, CAB archives, and compressed files so locally extracted proprietary files are not accidentally committed. Please never upload your original proprietary files to public repositories.

## 6. Methodology

Analysis combined PE version resource / import / export inspection, FAT12 filesystem parsing, `cabextract` unpacking, and static decompilation using Ghidra 12.2 (driven via REA 7.2.0 on macOS arm64) to identify how `.ime` DLLs read `.mb`. Findings were cross-checked with an independent pure-Python parser over the complete byte streams. Decompiler output is pseudocode (not original source code); field meanings were verified by byte-boundary assertions and full-record replay. Function addresses, Evidence IDs, and detailed structures are documented in [`docs/format-and-reversing.en.md`](docs/format-and-reversing.en.md).

---

## 7. Follow-up Study 1: Comparison and Lexicon Lineage of CHS and CHT Input Methods

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**
>
> **English translation:** The original software is copyrighted by Microsoft Corporation. This repository contains only personal research analysis results and does not provide software downloads.

In addition to the original OSR1 floppy sample, we analyzed the Traditional IMEs in **CHS RTM CD-ROM (`4.00.950`)** and **CHT RTM CD-ROM (Traditional Chinese `4.00.950`)**. Full details are in **[`docs/chs-cht-comparison.en.md`](docs/chs-cht-comparison.en.md)** (Chinese: [`chs-cht-comparison.md`](docs/chs-cht-comparison.md)), alongside an archived independent audit from raw binaries by a second model (K3.1 Pro): **[`docs/independent-review-k3-1.md`](docs/independent-review-k3-1.md)**.

Key findings (all audit corrections incorporated):

1. **Identical CHS Traditional IME files in RTM and OSR1**: All 8 Traditional IME files (`.ime`, `.mb`, `.hlp`, `.cnt`) in CHS RTM CD-ROM have SHA-256 hashes byte-identical to CHS OSR1 floppy originals. They linked on **`1995-12-01`** (`winpho.ime` at `15:14:51 UTC`, `wincha.ime` at `15:35:52 UTC`), in the same build wave as CHS's native Simplified IMEs on that disc — about **66.70 days** after CHT's native Zhuyin module (`1995-09-25`).
2. **Cangjie tables**: All **13,053** CHS characters are contained in CHT's **13,168** characters, with **100%** identical codes and **100%** identical candidate sets and ordering across **12,520** code groups. CHT's 115 extra characters form 115 extra codes that do not mix into existing CHS groups.
3. **Zhuyin tables**: All **13,083** CHT characters are contained in CHS's **13,097** characters; **99.51% (13,019)** of shared characters have identical pronunciation sets. The 64 exceptions split into **58 strict supersets in CHS** (extra sandhi/neutral-tone readings reflecting mainland pronunciation standards) and **6 completely disjoint sets**.
4. **Phrase lineage**: All **25,909** unique CHS multi-word phrases occur in CHT's lexicon (**CHS-only phrases = 0**). Specifically, **CHS's unique word set equals the unique combination set of the first 25,912 records of CHT's ordered prediction stream** (first 1,840 head groups fully kept, head #1,841 `逐` kept up to its 11th suffix `逐級`, and zero suffixes from head #1,842 `逕` onward). At raw-record multiset level, CHS's 25,933 records equal those 25,912 records plus 21 extra duplicate copies (two indistinguishable origin models are documented honestly).
5. **Same underlying master data, different usage and shells**: CHT uses Big5 `LCPTR`/`LCPHRASE` tables for **per-character next-word prediction** via Microsoft Taiwan's `UNIIME.DLL`. CHS converted that leading slice to GBK, computed phrase codes under its budget rule, and packed them into `.mb` on the Microsoft–Zhongyi `MBIme` framework for **typing whole phrases by code** (plus a text-prefix `词语联想` mode).
6. **Rigorous directionality note**: Shipped files strictly prove the subset/prefix relationships and common master origin. CHT's earlier PE link timestamps make "CHS reused existing CHT or common-upstream material" the more plausible account, but **parallel generation from one common ordered master cannot be strictly ruled out** from binaries alone.

Supporting tables are in `data/chs-cht-compare/`, and `scripts/decompile_tw_lexicons.py` reproduces CHT `.tbl` decoding from your own legally extracted local files.

## 8. Follow-up Study 2: Full-Coverage Sensitive-Word API Analysis of CHS Phrases

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**
>
> **English translation:** The original software is copyrighted by Microsoft Corporation. This repository contains only personal research analysis results and does not provide software downloads.

Full report: **[`docs/sensitive-words-analysis.en.md`](docs/sensitive-words-analysis.en.md)** (Chinese: [`sensitive-words-analysis.md`](docs/sensitive-words-analysis.md)).

Because CHS has **zero phrases absent from CHT**, there was no CHS-only subset to scan. Instead, we called a third-party moderation API (uapis.cn `sensitive-word/analyze`) on **all 25,909** CHS multi-word phrases and achieved **100% coverage**:

| Label / category (primary field `label`) | Count | Share |
| --- | --- | --- |
| Normal (`normal`) | 24,216 | 93.47% |
| **Sensitive total (`sensitive`)** | **1,693** | **6.53%** |
| ├ `insult` (abuse) | 745 | 2.88% |
| ├ **`political` (political)** | **541** | **2.09%** |
| ├ `fraud` (fraud) | 222 | 0.86% |
| ├ `porn` (adult) | 98 | 0.38% |
| └ `threat` (threat) | 87 | 0.34% |

- **High-confidence political hits**: **526 of the 541 political phrases (97.23%)** have confidence ≥ 0.9 (only 15 fall in 0.7–0.9). Filtering by `label` or by `category` gives the exact same 541 phrases. Non-political categories (especially `insult`) are prone to model false positives and should be reviewed manually.
- **Random-sample cross-check**: Our earlier random sample of 2,306 phrases produced 95% confidence intervals (sensitive 5.49%–7.49%, political 1.20%–2.25%) that both contain the final full-coverage figures (6.53%, 2.09%).
- **Complete analysis artifacts** in `data/sensitive-words/`:
  - `political_sensitive_words_only.txt` (**541 political phrases, plain list**)
  - `political_sensitive_all.tsv` (**541 political phrases with codes and confidence**)
  - `full_sensitive_hits.tsv` (all 1,693 sensitive hits)
  - `full_results_all.tsv` (all 25,909 per-phrase labels)
  - Full random-sample stage table (`random_sample_results.tsv`) and summary JSON
- **Security and reproduction**: All outputs are research-generated text labels with no Microsoft binaries. `scripts/check_sensitive_api.py` reads the API key **only from environment variable `UAPI_KEY`** (**no API key is present anywhere in this repository**), defaults to 15-phrase batches to avoid timeout/partial-billing issues, checkpoints every returned result immediately for resumability, and enforces credit/quota guards.
