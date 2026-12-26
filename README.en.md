# Windows 95 Traditional Input Method Lexicons: CHS vs. CHT Lineage and Sensitive-Word Check

[中文](README.md) | [English](README.en.md)

Simplified Chinese Windows 95 shipped with two Traditional Chinese input methods (Traditional Zhuyin and Traditional Cangjie). This project extracts their built-in character and word tables, compares them with the native input methods in Traditional Chinese Windows 95, and checks the wordlist for sensitive terms.

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**
>
> **English translation:** The original software is copyrighted by Microsoft Corporation. This repository contains only personal research analysis results and does not provide software downloads.

This repository contains **no Microsoft program files, installers, original `.inf` files, or download links** — only our own scripts, notes, and text tables.

---

## Follow-up Study 1: Where Did the Simplified Version's Traditional Wordlist Come From?

> Full report: [`docs/chs-cht-comparison.en.md`](docs/chs-cht-comparison.en.md) ([中文](docs/chs-cht-comparison.md)) | Independent audit by a second AI model (K3.1 Pro): [`docs/independent-review-k3-1.md`](docs/independent-review-k3-1.md)

**In plain terms: both sides used the same master wordlist. The Simplified version didn't invent its own words — it copied the very front portion of that master list and stored it in a different format.**

- **Multi-word phrases: only the front slice was taken.**
  - Both Traditional input methods in the Simplified OS share one set of **25,909 unique multi-word phrases**. **Every single one** exists in the Traditional version's lexicon, and **none** is unique to the Simplified version.
  - Walking down the Traditional version's original list in order, the Simplified set stops right after record **#25,912** (whose last phrase is `逐級`): all phrases under the first 1,840 leading characters are kept, only the first 11 under leading character #1,841 (`逐`), and **nothing** from the next character (`逕`) onward.
  - Why do 25,912 records reduce to 25,909 words? Three pairs inside that stretch were already duplicates. The Simplified files also hold 25,933 records in total (21 extra duplicate copies), and the exact stage that produced those extra copies cannot be pinned down from the shipped files (both possibilities are documented in the report).

- **Single-character tables: nearly identical codes.**
  - **Cangjie**: The Simplified side lists **13,053** characters; every code and every candidate ordering matches the Traditional side **100%** — it just omits about a hundred extra characters/symbols (the Traditional side has 13,168).
  - **Zhuyin**: **99.5% (13,019)** of shared characters have identical pronunciation sets. The 64 differences are simple: 58 cases where the Simplified side lists extra pronunciations (such as tone sandhi for “一”, matching mainland convention), and 6 where Taiwan and mainland reading standards genuinely differ.

- **Used differently, and built by different teams.**
  - Traditional version treats this data as **prediction/association**: after you type a character, it suggests what comes next (so phrases store no typing code).
  - Simplified version turns it into **type-a-code-to-get-a-word**: converts the text to the Simplified code page and assigns each phrase a Zhuyin or Cangjie code inside its own `.mb` lexicon.
  - Dates line up: Traditional binaries were compiled **1995-09-25** (Microsoft Taiwan), Simplified ones **1995-12-01** (Microsoft + Beijing Zhongyi), about **67 days** later. The 8 Simplified Traditional-IME files stayed byte-for-byte unchanged from RTM to OSR1.

*One honest caveat*: what is proven beyond doubt is “same master list, Simplified took the front slice.” Whether Simplified cut directly from a finished Traditional table or both sides generated from one shared master (full book for Traditional, first half for Simplified) cannot be proven 100% from the files alone (timing favors the former).

**Data**: [`data/chs-cht-compare/`](data/chs-cht-compare/) holds per-character comparison TSVs and phrase lists. With your own extracted Traditional tables, run `scripts/decompile_tw_lexicons.py` to re-decode.

---

## Follow-up Study 2: Are There Sensitive Words in the Reused Lexicon?

> Full report: [`docs/sensitive-words-analysis.en.md`](docs/sensitive-words-analysis.en.md) ([中文](docs/sensitive-words-analysis.md))

**Yes.** Because the Simplified lexicon has **zero words of its own** beyond the Traditional one, we sent **all 25,909** of its phrases to a third-party moderation API (uapis.cn). **Coverage: 100% (all 25,909 phrases tested).**

Results (using the API's main sensitive flag):

| Category | Count | Share |
| --- | --- | --- |
| Normal | 24,216 | 93.47% |
| **Sensitive total** | **1,693** | **6.53%** |
| Of which: **Political** | **541** | **2.09%** |
| Of which: Insult | 745 | 2.88% |
| Of which: Fraud | 222 | 0.86% |
| Of which: Adult/porn | 98 | 0.38% |
| Of which: Threat | 87 | 0.34% |

How to read these numbers:
- **Political hits are solid**: **526 of the 541 (97%)** were flagged with confidence ≥ 0.9. We exported these 541 phrases as standalone lists.
- **Don't take the “Insult” label at face value**: many are old phrases, dialect terms, or mildly negative words over-flagged by a modern model. Human review is needed. These are third-party model labels, not official rulings. **No API key is stored anywhere in this repository.**

**Grab the lists** (in `data/sensitive-words/`):
- **541 political phrases**: [`plain word list`](data/sensitive-words/political_sensitive_words_only.txt) | [`table with codes & confidence (Excel-ready)`](data/sensitive-words/political_sensitive_all.tsv)
- All 1,693 flagged phrases: [`full_sensitive_hits.tsv`](data/sensitive-words/full_sensitive_hits.tsv)
- All 25,909 phrase results: [`full_results_all.tsv`](data/sensitive-words/full_results_all.tsv)
- The folder also keeps the earlier random-sample run results and final summary JSON.

**Reproduce the scan yourself** (`scripts/check_sensitive_api.py` reads your key from an environment variable, defaults to small batches of 15 to avoid timeouts and wasted credits, saves results immediately for resuming, and caps credit spending):

```bash
export UAPI_KEY='your_own_api_key'
python3 scripts/check_sensitive_api.py \
  --words-file data/sensitive-words/chs_reused_words.json \
  --work-dir ./local_work/sensitive_scan \
  --out-dir ./local_work/sensitive_out
```

---

## Base Project: Original Table Decoding

Originally, this repo decoded the lexicons of the two Traditional input methods inside Simplified Windows 95 OSR1 (floppy release). Their wordlists live in `.mb` files: the phrases are Traditional characters stored in the Simplified Chinese encoding (GBK). Both shipped with **25,909** unique multi-word phrases (identical phrase text on both) plus character code tables; Microsoft removed these IMEs with a 1996 update floppy.

- Binary format and disassembly notes: [`docs/format-and-reversing.en.md`](docs/format-and-reversing.en.md) ([中文](docs/format-and-reversing.md))
- Side-by-side phrase codes: [`data/shared_words_winpho_wincha.tsv`](data/shared_words_winpho_wincha.tsv)
- All other exported tables (`winpho_*.tsv`, `wincha_*.tsv`, `report.json`) are in `data/`, regenerable from your own `.mb` files with `scripts/decompile_mb_lexicon.py`. All `.tsv` files open directly in Excel (UTF-8 with BOM).

---

## Compliance

- **No Microsoft binaries, original `.inf` files, images, or download links** (enforced by `.gitignore`).
- Original software copyright belongs to Microsoft Corporation. All files under `data/` are text analysis results produced by our scripts, for personal research reference only.
