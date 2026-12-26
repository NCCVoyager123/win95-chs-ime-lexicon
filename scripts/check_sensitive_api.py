#!/usr/bin/env python3
"""Reproduce the CHS Traditional IME phrase sensitive-word scan via the uapis.cn API.

Compliance and budget safeguards:
- Reads the API key ONLY from an environment variable (default name: UAPI_KEY).
  Never hardcode keys in this script or store them in output files.
- Uses small batches by default (15 keywords per request) because larger batches
  on this endpoint frequently time out or return truncated subsets and still get billed.
- Saves every returned per-keyword result immediately to a JSONL checkpoint file.
  Words already present in the checkpoint are never re-requested.
- Stops submitting new requests when either remaining account free credits fall below
  --min-quota-left or session header-observed credits reach --max-credits.
- Writes text results only (TSV and JSON summaries); no Microsoft files are read or written.

Usage example:
  export UAPI_KEY='your_own_api_key_from_uapis_console'
  python3 scripts/check_sensitive_api.py \
      --words-file data/sensitive-words/chs_reused_words.json \
      --work-dir ./local_work/sensitive_scan \
      --out-dir ./local_work/sensitive_out
"""
import argparse
import collections
import csv
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

API_URL = 'https://uapis.cn/api/v1/sensitive-word/analyze'


def load_checkpoint(path: Path, valid_words: set) -> dict:
    done = {}
    if path.exists():
        for line in path.read_text(encoding='utf-8').splitlines():
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get('k') in valid_words and isinstance(r.get('label'), str):
                done[r['k']] = {
                    'k': r['k'],
                    'label': r.get('label'),
                    'category': r.get('category'),
                    'confidence': r.get('confidence'),
                }
    return done


def main():
    ap = argparse.ArgumentParser(description='Resumable budget-guarded sensitive-word scan for CHS phrase list')
    ap.add_argument('--words-file', type=Path, required=True, help='JSON list of unique phrases to check')
    ap.add_argument('--work-dir', type=Path, required=True, help='Local directory for resumable checkpoint JSONL (keep out of Git)')
    ap.add_argument('--out-dir', type=Path, required=True, help='Local directory for final TSV/JSON outputs')
    ap.add_argument('--api-key-env', default='UAPI_KEY', help='Environment variable holding the uapis.cn API key (default: UAPI_KEY)')
    ap.add_argument('--batch-size', type=int, default=15, help='Keywords per API call (default: 15; small batches avoid server-side budget truncation)')
    ap.add_argument('--workers', type=int, default=3, help='Concurrent worker threads (default: 3)')
    ap.add_argument('--max-req-per-sec', type=float, default=3.0, help='Global request start rate cap (default: 3.0 req/s)')
    ap.add_argument('--timeout', type=float, default=25.0, help='Per-request timeout in seconds (default: 25)')
    ap.add_argument('--max-attempts-per-word', type=int, default=5, help='Max unreturned requeues per word (default: 5)')
    ap.add_argument('--max-credits', type=int, default=3000, help='Max session header-observed credits before stopping (default: 3000)')
    ap.add_argument('--min-quota-left', type=int, default=50, help='Minimum remaining free credits reserve before stopping (default: 50)')
    args = ap.parse_args()

    key = os.environ.get(args.api_key_env, '').strip()
    if not key:
        print(f'ERROR: set API key in environment variable {args.api_key_env}', file=sys.stderr)
        sys.exit(2)

    words = json.loads(args.words_file.read_text(encoding='utf-8'))
    if not isinstance(words, list) or not all(isinstance(w, str) for w in words):
        print('ERROR: words file must be a JSON array of strings', file=sys.stderr)
        sys.exit(2)
    word_set = set(words)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    ckpt = args.work_dir / 'checkpoint.jsonl'

    done = load_checkpoint(ckpt, word_set)
    print(f'Total unique target words: {len(word_set)}; already in checkpoint: {len(done)}', flush=True)

    from collections import deque
    q = deque(w for w in words if w not in done)
    lock = threading.Lock()
    t_lock = threading.Lock()
    next_start = [0.0]
    attempts = collections.Counter()
    stop_event = threading.Event()
    stats = {'calls': 0, 'charged': 0, 'quota_left': None}

    f = open(ckpt, 'a', encoding='utf-8')

    def throttle():
        with t_lock:
            now = time.time()
            interval = 1.0 / max(0.1, args.max_req_per_sec)
            if next_start[0] > now:
                time.sleep(next_start[0] - now)
                now = time.time()
            next_start[0] = now + interval

    def worker():
        while not stop_event.is_set():
            batch = []
            with lock:
                while q and q[0] in done:
                    q.popleft()
                while q and len(batch) < args.batch_size:
                    w = q.popleft()
                    if w not in done:
                        batch.append(w)
                if not batch:
                    return
            throttle()
            body = json.dumps({'keywords': batch}, ensure_ascii=False).encode('utf-8')
            req = urllib.request.Request(
                API_URL, data=body,
                headers={'Content-Type': 'application/json', 'Authorization': f'Bearer {key}', 'User-Agent': 'Mozilla/5.0'},
                method='POST',
            )
            try:
                with urllib.request.urlopen(req, timeout=args.timeout) as r:
                    raw = r.read().decode('utf-8')
                    hdr_rl = r.headers.get('Ratelimit') or ''
                    charged = int(r.headers.get('Uapi-Credits-Charged') or 4)
                resp = json.loads(raw)
                with lock:
                    stats['calls'] += 1
                    stats['charged'] += charged
                    m = re.search(r'"billing-quota";r=(\d+)', hdr_rl) or re.search(r'"visitor-quota";r=(\d+)', hdr_rl)
                    if m:
                        qv = int(m.group(1))
                        stats['quota_left'] = qv if stats['quota_left'] is None else min(stats['quota_left'], qv)
                    if stats['charged'] >= args.max_credits or (stats['quota_left'] is not None and stats['quota_left'] < args.min_quota_left):
                        stop_event.set()
                    for x in resp.get('results') or []:
                        k = x.get('k')
                        if k in batch and k not in done:
                            rec = {'k': k, 'label': x.get('label'), 'category': x.get('category'), 'confidence': x.get('confidence')}
                            done[k] = rec
                            f.write(json.dumps(rec, ensure_ascii=False) + '\n')
                    f.flush()
            except Exception as e:
                with lock:
                    stats['charged'] += 0  # server may still charge timed-out calls account-side

            with lock:
                for w in batch:
                    if w not in done:
                        attempts[w] += 1
                        if not stop_event.is_set() and attempts[w] < args.max_attempts_per_word:
                            q.append(w)
                n_done = len(done)
            print(f'Progress: {n_done}/{len(word_set)} words, calls={stats["calls"]}, header_charged={stats["charged"]}, quota_left~={stats["quota_left"]}', flush=True)
            time.sleep(0.3)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, args.workers))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    f.close()

    ordered = [done[w] for w in words if w in done]
    with open(args.out_dir / 'results_all.tsv', 'w', encoding='utf-8-sig', newline='') as fp:
        w = csv.writer(fp, delimiter='\t', lineterminator='\r\n')
        w.writerow(['词组', '标签', '分类', '置信度'])
        for x in ordered:
            w.writerow([x['k'], x['label'], x['category'], x['confidence']])

    flagged = [x for x in ordered if x['label'] == 'sensitive']
    with open(args.out_dir / 'sensitive_hits.tsv', 'w', encoding='utf-8-sig', newline='') as fp:
        w = csv.writer(fp, delimiter='\t', lineterminator='\r\n')
        w.writerow(['词组', '标签', '分类', '置信度'])
        for x in flagged:
            w.writerow([x['k'], x['label'], x['category'], x['confidence']])

    summary = {
        'total_target': len(word_set),
        'total_analyzed': len(ordered),
        'uncovered_count': len(word_set) - len(ordered),
        'stopped_by_credit_guard': stop_event.is_set(),
        'label_counts': dict(collections.Counter(x['label'] for x in ordered)),
        'flagged_category_counts': dict(collections.Counter(x['category'] for x in flagged)),
        'api_calls': stats['calls'],
        'header_charged_sum': stats['charged'],
    }
    (args.out_dir / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
