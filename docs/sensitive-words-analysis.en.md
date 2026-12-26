# Full-Lexicon Sensitive-Word API Analysis of the CHS Traditional Input Method Phrase Table

[中文](sensitive-words-analysis.md) | [English](sensitive-words-analysis.en.md)

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**
>
> **English translation:** The original software is copyrighted by Microsoft Corporation. This repository contains only personal research analysis results and does not provide software downloads.

## 1. Executive Summary

1. **Does the CHS phrase lexicon contain phrases absent from the CHT lexicon? No — zero unique CHS phrases.**
   - The multi-word phrase sets of CHS Traditional Zhuyin and CHS Traditional Cangjie are **identical**: **25,909** unique phrases each, 2–8 characters long, consisting entirely of Chinese characters with no punctuation or sentence-level symbols.
   - All **25,909** phrases fall within CHT's prediction lexicon full combinations (`head + suffix`, **44,621** unique combinations). CHS has **0** unique phrases. Consequently, the conditional sub-task “scan phrases unique to CHS” had **no target set** and consumed **zero** API credits.
2. **Scanning all 25,909 CHS phrases via a third-party moderation API (100% coverage) confirms that the lexicon contains model-flagged sensitive words.**
   - Using the API's core field `label`, **1,693 phrases (6.53%)** are classified as `sensitive`. Among them, **`political` phrases number 541 (2.09%)**, and **526 of those 541 political hits (97.23%) carry confidence ≥ 0.9**.
   - The **complete list of political-sensitive phrases** is provided as plain-text and tabular exports (see Section 5).

> Disclaimer: Results come from model predictions of the third-party commercial moderation service **uapis.cn** (`POST https://uapis.cn/api/v1/sensitive-word/analyze`). **They are model predictions, may contain false positives, and do not constitute official or legal determinations.** Always cross-check confidence scores and review the exported detail files.

---

## 2. Scope, Endpoint, and Field Semantics

- **Target set**: All multi-character phrases in section 7 of CHS `winpho.mb` (**25,909** unique phrases; verified identical to CHS Cangjie phrases and to the unique combination set of the first 25,912 records of the CHT prediction stream). Saved as a JSON array in `data/sensitive-words/chs_reused_words.json`.
- **Endpoint & authentication**: `POST https://uapis.cn/api/v1/sensitive-word/analyze`, with header `Authorization: Bearer <API Key>`. Our script reads the key **only from environment variable `UAPI_KEY`**; **no API key appears anywhere in this repository**.
- **Request & response format**: This analysis used batch JSON bodies `{"keywords": [...]}` (the OpenAPI schema documents `keyword` as a single string; array batches correspond to the example form). The response contains a `results` array of objects with:
  - `k`: original phrase string;
  - `label`: core label, `sensitive` or `normal` — **used as the primary counting field** in this report;
  - `category`: subcategory (`safe`, `political`, `insult`, `fraud`, `porn`, `threat`, etc.);
  - `confidence`: model confidence in [0.0, 1.0].
- **Label vs. category edge cases**: Of the 25,909 phrases, **1,693** have `label=sensitive`. **9** `label=normal` entries carry a non-`safe` `category` (e.g. `insult`/`fraud`), and another **3** have `category=normal`. **For political hits, filtering by `label=sensitive` AND `category=political` yields the exact same set of 541 phrases as filtering by `category=political` alone (zero set difference)**, so political figures are unaffected by this nuance.

---

## 3. Final Full-Coverage Results (25,909 / 25,909 Phrases)

All **25,909** unique phrases received valid API classifications (coverage **100%**, **0** uncovered). Sixty phrases that did not return during the initial large-batch pass were successfully completed in a small-batch top-up pass.

### 3.1 Label and Category Breakdown

| Label / category | Phrases | Share of all 25,909 phrases |
| --- | --- | --- |
| Normal (`label = normal`) | **24,216** | **93.47%** |
| **Sensitive total (`label = sensitive`)** | **1,693** | **6.53%** |
| 　├ `insult` (abuse / offensive) | 745 | 2.88% |
| 　├ **`political` (political)** | **541** | **2.09%** |
| 　├ `fraud` (fraud) | 222 | 0.86% |
| 　├ `porn` (adult / pornographic) | 98 | 0.38% |
| 　└ `threat` (threat) | 87 | 0.34% |

> The five category rows partition the 1,693 `label=sensitive` phrases (`745 + 541 + 222 + 98 + 87 = 1,693`). Percentages are rounded individually to two decimal places.

### 3.2 Confidence Distribution

| Confidence band | Political subset (541 phrases) | All sensitive hits (1,693 phrases) |
| --- | --- | --- |
| **≥ 0.9 (high confidence)** | **526** (**97.23%** of political; **2.03%** of whole lexicon) | **1,003** (**59.24%** of sensitive hits) |
| 0.7 – 0.9 | 15 | 690 |
| < 0.7 | 0 | 0 |

Interpretation:
- **Political hits are predominantly high-confidence**: 526 out of 541 political phrases score ≥ 0.9.
- **Non-political categories — especially `insult` — warrant skepticism**: modern moderation models tend to over-flag historical slang, dialectal forms, and mildly derogatory compounds from a 1995 lexicon as `insult`. We publish the unfiltered model output for research transparency, but manual review is advised before drawing strong conclusions.

---

## 4. Cross-Validation Against the Earlier Random-Sample Estimate

Before obtaining full coverage, we drew a reproducible uniform random sample of 3,000 phrases (seed `1995`) and completed **2,306** sample phrases under anonymous guest free-tier limits. At that stage:
- Estimated `sensitive` share: **6.418%**, 95% CI **[5.49%, 7.49%]**.
- Estimated `political` share: **1.65%**, 95% CI **[1.20%, 2.25%]**.

Once 100% coverage was reached, the true full-lexicon figures were **6.53% sensitive** and **2.09% political** — **both full-coverage ground-truth values fall inside the earlier 95% confidence intervals**. We also publish the complete random-sample stage artifacts (`random_sample_results.tsv` and `random_sample_summary.json`) for auditing.

### Measured API Billing and Batch-Size Behavior (Cost Notes)

- Per-call charge is a flat **4 credits per call** on a logged-in free account (occasionally 2 credits on cache hits). The logged-in free monthly quota is **3,500 credits** (account paid balance remained 0 cents — **zero money was spent**).
- **Large batches suffer timeouts and truncated subsets while still being billed**: with batches of 60–100 phrases, the backend appears to process keywords under an internal time budget, frequently returning partial result arrays (e.g. `total=37` for 50 inputs) or hanging past 45 seconds. **Timed-out calls that never returned response headers were still debited on the account's monthly quota**: sum of `Uapi-Credits-Charged` on received responses was 1,476 credits, whereas account free-quota remaining dropped from ~3,496 to ~676 (account-side consumption ≈ 2,820 credits for that phase).
- **Small batches (15 phrases) are stable**: topping up the remaining 60 stubborn phrases in **15-phrase batches** succeeded on **all 4 calls (15/15 returned each) in ~0.5 seconds total for 16 credits**. Our companion script therefore defaults to `--batch-size 15` and includes partial-result checkpointing, never resending completed words, per-word attempt caps, and dual credit/quota guards.
- Final remaining account free credits were approximately **656** (paid balance **0**). Your API key was never written to any script, log, report, or data file.

---

## 5. Data File Index and Compliance

Every file below is plain text (TSV / TXT / JSON) produced by our analysis scripts. **This repository contains no Microsoft binaries, no original Microsoft `.inf` files, and no software download links.** Transient intermediate `.jsonl` checkpoint streams and one-off task parameter files are omitted because their final content is fully consolidated into the final tables below.

Files in `data/sensitive-words/`:

| File | Description |
| --- | --- |
| **`political_sensitive_words_only.txt`** | **Plain list of all 541 political-sensitive phrases** (one phrase per line, UTF-8 without BOM) |
| **`political_sensitive_all.tsv`** | **Detail table of all 541 political-sensitive phrases** (index, phrase, length, CHS Zhuyin code, label, category, confidence; UTF-8 with BOM + CRLF, Excel-ready) |
| **`full_sensitive_hits.tsv`** | **All 1,693 `label=sensitive` hits** (phrase, label, category, confidence; UTF-8 with BOM) |
| `full_results_all.tsv` | **Complete final results for all 25,909 phrases** (100% coverage, UTF-8 with BOM) |
| `chs_reused_words.json` | JSON list of the 25,909 target phrases (input for reproduction script) |
| `summary.json` | Unified final 100%-coverage summary (confidence buckets, field-semantics note, random-sample cross-check) |
| `random_sample_results.tsv` | Complete per-word results from the **2,306** analyzed phrases of the earlier random-sample stage (kept for process audit) |
| `random_sample_summary.json` | Summary JSON from that random-sample stage (3,000 target / 2,306 completed — intermediate stage artifact, superseded by final summary) |

---

## 6. Reproducing with Your Own API Key

Script: `scripts/check_sensitive_api.py` (Python standard library only; key read exclusively from an environment variable and never written to output files). Keep checkpoints and outputs in a local folder outside Git (or under the ignored `local_work/` directory):

```bash
export UAPI_KEY='your_own_uapis_api_key_here'

python3 scripts/check_sensitive_api.py \
  --words-file data/sensitive-words/chs_reused_words.json \
  --work-dir ./local_work/sensitive_scan \
  --out-dir ./local_work/sensitive_out \
  --batch-size 15 \
  --workers 3 \
  --max-credits 3000 \
  --min-quota-left 50
```

Key options:
- `--batch-size` (default 15): small batches on this endpoint returned complete, non-truncated results with minimal timeouts. Whatever the batch size, **every returned word is flushed to the checkpoint immediately**, and words already checkpointed are never sent again.
- `--work-dir`: stores `checkpoint.jsonl`. Re-running the same command after interruption resumes automatically without re-charging completed words.
- `--max-credits` / `--min-quota-left`: dual budget brakes — stops submitting new requests once cumulative header-observed credits reach the cap or remaining free quota drops below the reserve.

Security reminder: treat API keys as secrets — never commit them to Git. Rotate the key on uapis.cn if it is ever exposed.
