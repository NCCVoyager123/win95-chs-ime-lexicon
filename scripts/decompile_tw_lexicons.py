#!/usr/bin/env python3
import argparse
import collections
import hashlib
import json
import struct
from pathlib import Path

ZHUYIN_LABEL_FALLBACK = [
    '　', 'ㄅ', 'ㄆ', 'ㄇ', 'ㄈ', 'ㄉ', 'ㄊ', 'ㄋ', 'ㄌ', 'ㄍ', 'ㄎ', 'ㄏ',
    'ㄐ', 'ㄑ', 'ㄒ', 'ㄓ', 'ㄔ', 'ㄕ', 'ㄖ', 'ㄗ', 'ㄘ', 'ㄙ', 'ㄧ', 'ㄨ',
    'ㄩ', 'ㄚ', 'ㄛ', 'ㄜ', 'ㄝ', 'ㄞ', 'ㄟ', 'ㄠ', 'ㄡ', 'ㄢ', 'ㄣ', 'ㄤ',
    'ㄥ', 'ㄦ', 'ˉ', 'ˊ', 'ˇ', 'ˋ', '˙',
]

CJ_ASCII = {k: chr(ord('a') + k - 1) for k in range(1, 27)}


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(p):
    return sha256_bytes(Path(p).read_bytes())


def is_han(ch):
    o = ord(ch)
    return (0x4E00 <= o <= 0x9FFF) or (0x3400 <= o <= 0x4DBF) or (0xF900 <= o <= 0xFAFF)


def char_category(ch):
    if is_han(ch):
        return '汉字'
    if ch in ZHUYIN_LABEL_FALLBACK[1:38]:
        return '注音符号'
    return '其他/符号标点'


def u16_le(b):
    assert len(b) % 2 == 0
    return list(struct.unpack(f'<{len(b) // 2}H', b))


def pe_rcdata_resource(pe, target_type, target_id):
    assert pe[:2] == b'MZ'
    pe_off = struct.unpack_from('<I', pe, 0x3C)[0]
    assert pe[pe_off:pe_off + 4] == b'PE\x00\x00'
    nsec = struct.unpack_from('<H', pe, pe_off + 6)[0]
    optsz = struct.unpack_from('<H', pe, pe_off + 20)[0]
    opt = pe_off + 24
    assert struct.unpack_from('<H', pe, opt)[0] == 0x10B
    rsrc_rva = struct.unpack_from('<I', pe, opt + 96 + 8 * 2)[0]
    secs = []
    soff = opt + optsz
    for i in range(nsec):
        _, vsz, va, rawsz, rawptr = struct.unpack_from('<8sIIII', pe, soff + 40 * i)
        secs.append((va, vsz, rawsz, rawptr))
    base = next(rawptr - va for va, vsz, rawsz, rawptr in secs if va <= rsrc_rva < va + max(vsz, rawsz))
    root = base + rsrc_rva

    def rname(val):
        if val & 0x80000000:
            return ('str', val & 0x7FFFFFFF)
        return ('id', val)

    def resolve_rva(drva):
        return next(rawptr + (drva - va) for va, vsz, rawsz, rawptr in secs if va <= drva < va + rawsz)

    found = None

    def walk(off, path):
        nonlocal found
        o = root + off
        _, _, _, _, n1, n2 = struct.unpack_from('<2I4H', pe, o)
        for i in range(n1 + n2):
            nm, sub = struct.unpack_from('<2I', pe, o + 16 + 8 * i)
            cur = rname(nm)
            if sub & 0x80000000:
                walk(sub & 0x7FFFFFFF, path + (cur,))
            else:
                de = root + sub
                drva, dsz = struct.unpack_from('<2I', pe, de)
                full = path + (cur,)
                if full[0] == ('id', target_type) and len(full) >= 2 and full[1] == ('id', target_id):
                    fo = resolve_rva(drva)
                    found = pe[fo:fo + dsz]
                    return

    walk(0, ())
    if found is None:
        raise ValueError(f'resource type={target_type} id={target_id} not found')
    return found


def parse_ime_config(ime_bytes):
    r100 = pe_rcdata_resource(ime_bytes, 10, 0x100)
    r110 = pe_rcdata_resource(ime_bytes, 10, 0x110)
    assert len(r100) == 312 and len(r110) == 128
    max_keys = struct.unpack_from('<H', r100, 8)[0]
    group_count = struct.unpack_from('<H', r100, 10)[0]
    bits = 1
    while group_count >= (1 << bits):
        bits += 1
    key_mask = (1 << bits) - 1
    full_mask = 0
    for _ in range(max_keys):
        full_mask = ((full_mask << bits) | key_mask) & 0xFFFFFFFF
    stride = (bits * max_keys + 7) // 8
    key_labels = [
        r100[0x34 + 2 * i:0x36 + 2 * i].decode('big5')
        for i in range(43)
    ]
    tbl_names = []
    for i in range(4):
        chunk = r110[i * 32:(i + 1) * 32]
        tbl_names.append(chunk.split(b'\x00')[0].decode('ascii'))
    return {
        'max_keys': max_keys,
        'group_count_field_0x516': group_count,
        'bits_per_key_0x508': bits,
        'key_mask_0x4f4': key_mask,
        'full_mask_0x4f8': full_mask,
        'record_stride_bytes_0x4fc': stride,
        'key_labels_big5': key_labels,
        'tbl_names_res_0x110': tbl_names,
    }


def bucket_index_exact(arr, pos):
    n = len(arr)
    local_8 = 0
    local_14 = n
    local_c = local_14 // 2
    while local_8 <= local_14:
        v = arr[local_c] if 0 <= local_c < n else 0xFFFF
        if v < pos:
            local_8 = local_c + 1
        else:
            if v <= pos:
                break
            local_14 = local_c - 1
        local_c = (local_14 + local_8) // 2
    local_8 = 0 if local_c < 1 else local_c - 1
    while True:
        if n <= local_8:
            return 0
        if pos < arr[local_8]:
            break
        local_8 += 1
    return local_8 - 1


def parse_phon(orig_dir):
    ime = (orig_dir / 'phon.ime').read_bytes()
    cfg = parse_ime_config(ime)
    t0_name, t1_name, t2_name = [x.lower() for x in cfg['tbl_names_res_0x110'][:3]]
    t0 = (orig_dir / t0_name).read_bytes()
    ptr = u16_le((orig_dir / t1_name).read_bytes())
    code_arr = u16_le((orig_dir / t2_name).read_bytes())
    max_keys = cfg['max_keys']
    bits = cfg['bits_per_key_0x508']
    kmask = cfg['key_mask_0x4f4']
    fmask = cfg['full_mask_0x4f8']
    stride = cfg['record_stride_bytes_0x4fc']
    labels = cfg['key_labels_big5']
    t0_pad = t0 + b'\x00\x00'

    bucket_codes = []
    for b in range(len(ptr)):
        cb = struct.unpack_from('<I', t0_pad, stride * b)[0] & fmask
        slots = []
        l = cb
        for i in range(max_keys - 1, -1, -1):
            slots.append((l, i))
            l >>= bits
        slot_vals = [0] * max_keys
        for val, idx in slots:
            slot_vals[idx] = val & kmask
        bucket_codes.append((cb, slot_vals))

    slice_zy = {}
    for b in range(len(ptr)):
        s = ptr[b]
        e = ptr[b + 1] if b + 1 < len(ptr) else len(code_arr)
        if s < e:
            cb, slot_vals = bucket_codes[b]
            valid_slots = [k for k in slot_vals if k != 0]
            assert all(1 <= k <= 42 for k in valid_slots), (b, slot_vals)
            zy = ''.join(labels[k] for k in valid_slots)
            for pos in range(s, e):
                assert bucket_index_exact(ptr, pos) == b, (pos, b, bucket_index_exact(ptr, pos))
            slice_zy[b] = zy

    ranges = sorted(
        (ptr[b], ptr[b + 1] if b + 1 < len(ptr) else len(code_arr), b)
        for b in slice_zy
    )
    assert ranges[0][0] == 0 and ranges[-1][1] == len(code_arr)
    assert all(ranges[i][1] == ranges[i + 1][0] for i in range(len(ranges) - 1)), 'PHONPTR slices must partition PHONCODE'

    pos_to_code = [None] * len(code_arr)
    pos_to_bucket = [None] * len(code_arr)
    for b, zy in slice_zy.items():
        s = ptr[b]
        e = ptr[b + 1] if b + 1 < len(ptr) else len(code_arr)
        for p in range(s, e):
            pos_to_code[p] = zy
            pos_to_bucket[p] = b

    records = []
    by_char = collections.defaultdict(list)
    by_char_info = {}
    char_rev_codes = collections.defaultdict(list)
    code_to_chars = collections.defaultdict(list)
    code_to_idxstr = {}
    same_code_rank = collections.Counter()

    for pos, v in enumerate(code_arr):
        big5_val = v | 0x8000
        ch = bytes([big5_val >> 8, big5_val & 0xFF]).decode('cp950')
        zy = pos_to_code[pos]
        assert zy
        prim = bool(v & 0x8000)
        b = pos_to_bucket[pos]
        slots = [k for k in bucket_codes[b][1] if k != 0]
        idx_str = ' '.join(str(k) for k in slots)
        same_code_rank[zy] += 1
        records.append({
            'seq': pos + 1,
            'pos': pos,
            'code': zy,
            'idx_str': idx_str,
            'ch': ch,
            'cat': char_category(ch),
            'big5_hex': f'{big5_val:04X}',
            'raw_u16': f'{v:04X}',
            'primary': prim,
            'code_order': same_code_rank[zy],
            'bucket': b,
        })
        if ch not in by_char_info:
            by_char_info[ch] = (char_category(ch), f'{big5_val:04X}', len(by_char_info) + 1)
        if zy not in by_char[ch]:
            by_char[ch].append(zy)
        rev_list = char_rev_codes[ch]
        rev_list.append(zy)
        if prim and len(rev_list) > 1:
            rev_list[0], rev_list[-1] = rev_list[-1], rev_list[0]
        if ch not in code_to_chars[zy]:
            code_to_chars[zy].append(ch)
        code_to_idxstr[zy] = idx_str

    char_rows = []
    for ch, info in sorted(by_char_info.items(), key=lambda kv: kv[1][2]):
        cat, bhex, order = info
        all_codes = by_char[ch]
        rev_codes = char_rev_codes[ch]
        char_rows.append([
            order, ch, cat, bhex, len(all_codes),
            ' / '.join(rev_codes), ' / '.join(all_codes), rev_codes[0],
        ])

    code_rows = []
    code_txt_lines = []
    ordered_codes = []
    for b in range(len(ptr)):
        if b in slice_zy and slice_zy[b] not in ordered_codes:
            ordered_codes.append(slice_zy[b])
    assert len(ordered_codes) == len(set(ordered_codes)) == len(slice_zy)
    for i, zy in enumerate(ordered_codes, 1):
        chars = code_to_chars[zy]
        code_rows.append([i, zy, code_to_idxstr[zy], len(zy), len(chars), ''.join(chars)])
        code_txt_lines.append(f'{zy} {"".join(chars)}')

    stats = {
        'total_char_code_records': len(records),
        'unique_characters': len(by_char),
        'unique_han_characters': sum(1 for ch in by_char if is_han(ch)),
        'unique_zhuyin_symbols': sum(1 for ch in by_char if char_category(ch) == '注音符号'),
        'unique_other_symbols': sum(1 for ch in by_char if char_category(ch) == '其他/符号标点'),
        'distinct_codes': len(ordered_codes),
        'phon_table_records_including_2_sentinels': len(ptr),
        'phon_table_sentinel_buckets': len(ptr) - len(slice_zy),
        'chars_with_multiple_distinct_codes': sum(1 for v in by_char.values() if len(v) > 1),
        'duplicate_identical_char_code_pairs': len(records) - len({(r['ch'], r['code']) for r in records}),
        'code_length_dist_by_records': dict(sorted(collections.Counter(len(r['code']) for r in records).items())),
        'code_length_dist_by_distinct_codes': dict(sorted(collections.Counter(len(z) for z in ordered_codes).items())),
        'all_slices_partition_phoncode_and_match_binary_search': True,
        'all_reverse_codes_reconstruct_from_phontbl_slots': True,
    }
    return cfg, records, char_rows, code_rows, code_txt_lines, stats, t0_name, t1_name, t2_name


def parse_chajei(orig_dir):
    ime = (orig_dir / 'chajei.ime').read_bytes()
    cfg = parse_ime_config(ime)
    t0_name, t1_name, t2_name = [x.lower() for x in cfg['tbl_names_res_0x110'][:3]]
    t0_u16 = u16_le((orig_dir / t0_name).read_bytes())
    t1_u16 = u16_le((orig_dir / t1_name).read_bytes())
    t2_u16 = u16_le((orig_dir / t2_name).read_bytes())
    labels = cfg['key_labels_big5']
    bits = cfg['bits_per_key_0x508']
    max_keys = cfg['max_keys']
    kmask = cfg['key_mask_0x4f4']

    assert t0_u16[-1] == len(t2_u16) and t0_u16[0] == 0
    assert all(t0_u16[i] <= t0_u16[i + 1] for i in range(len(t0_u16) - 1)), 'A15 u16 offsets must be non-decreasing'
    assert len(t1_u16) == len(t2_u16)

    records = []
    code_to_chars = collections.defaultdict(list)
    code_to_roots = {}
    ordered_codes = []
    all_idx = set()
    same_code_rank = collections.Counter()

    for pos, b5 in enumerate(t2_u16):
        ch = bytes([b5 >> 8, b5 & 0xFF]).decode('cp950')
        u2 = bucket_index_exact(t0_u16, pos)
        # Exact decompiled expression from FUN_10009985:
        local_38 = ((t1_u16[pos] << bits) | ((u2 // 0x1B) << ((bits & 7) << 2))) & 0xFFFFFFFF
        local_34 = kmask << ((bits * 3) & 0x1F)
        for local_44 in range(1, max_keys):
            if (local_38 & local_34) == 0:
                local_38 |= (u2 % 0x1B) << (((max_keys - local_44 - 1) * bits) & 0x1F)
                break
            local_34 >>= bits

        slot_vals = [0] * max_keys
        l = local_38
        for i in range(max_keys - 1, -1, -1):
            slot_vals[i] = l & kmask
            l >>= bits
        keys = [k for k in slot_vals if k != 0]
        assert all(1 <= k <= 26 for k in keys), (pos, slot_vals)
        all_idx.update(keys)
        code = ''.join(CJ_ASCII[k] for k in keys)
        roots = ''.join(labels[k] for k in keys)
        idx_str = ' '.join(str(k) for k in keys)

        same_code_rank[code] += 1
        if code not in code_to_chars:
            ordered_codes.append(code)
        code_to_chars[code].append(ch)
        code_to_roots[code] = roots

        records.append({
            'seq': pos + 1,
            'pos': pos,
            'code': code,
            'roots': roots,
            'idx_str': idx_str,
            'key_len': len(code),
            'ch': ch,
            'cat': char_category(ch),
            'big5_hex': f'{b5:04X}',
            'code_order': same_code_rank[code],
            'bucket_u2': u2,
        })

    # Verify every position in each A15 bucket maps back to that bucket index.
    for b in range(len(t0_u16) - 1):
        for pos in range(t0_u16[b], t0_u16[b + 1]):
            assert records[pos]['bucket_u2'] == b

    code_rows = []
    code_txt_lines = []
    for i, code in enumerate(ordered_codes, 1):
        chars = code_to_chars[code]
        roots = code_to_roots[code]
        code_rows.append([i, code, roots, len(code), len(chars), ''.join(chars)])
        code_txt_lines.append(f'{code} {"".join(chars)}')

    stats = {
        'total_char_code_records': len(records),
        'unique_characters': len({r['ch'] for r in records}),
        'unique_han_characters': sum(1 for r in records if is_han(r['ch'])),
        'unique_other_symbols': sum(1 for r in records if not is_han(r['ch'])),
        'distinct_codes': len(ordered_codes),
        'a15_u16_entry_count_including_sentinel': len(t0_u16),
        'a15_bucket_count_27x27': 0x1B * 0x1B,
        'key_indices_observed': sorted(all_idx),
        'code_length_dist_by_char_records': dict(sorted(collections.Counter(r['key_len'] for r in records).items())),
        'code_length_dist_by_distinct_codes': dict(sorted(collections.Counter(len(c) for c in ordered_codes).items())),
        'chars_sharing_code_with_other_chars': sum(len(v) for v in code_to_chars.values() if len(v) > 1),
        'all_a15_bucket_ranges_match_binary_search_u2': True,
    }
    return cfg, records, code_rows, code_txt_lines, stats, t0_name, t1_name, t2_name


def parse_lc_association(orig_dir):
    ptr_raw = (orig_dir / 'lcptr.tbl').read_bytes()
    phr = (orig_dir / 'lcphrase.tbl').read_bytes()
    assert len(ptr_raw) % 4 == 0 and len(phr) % 2 == 0
    ents = [struct.unpack_from('<2H', ptr_raw, i * 4) for i in range(len(ptr_raw) // 4)]
    phr_u16 = u16_le(phr)
    assert ents[0] == (0, 0)
    assert ents[-1][0] == 0xFFFF
    assert ents[-1][1] * 2 == len(phr)

    rows = []
    seen_pair = {}
    full_txt_lines = []
    suffix_lens = collections.Counter()
    total_u16_consumed = 0
    for i in range(1, len(ents) - 1):
        b5, st = ents[i]
        en = ents[i + 1][1]
        head = bytes([b5 >> 8, b5 & 0xFF]).decode('cp950')
        cur = []
        cand_order = 0
        w_off = st
        for w in phr_u16[st:en]:
            if (w & 0x8000) == 0:
                cur.append(w | 0x8000)
                out = bytearray()
                for v in cur:
                    s = ((v >> 8) | ((v & 0xFF) << 8)) & 0xFFFF
                    out.append(s & 0xFF)
                    out.append(s >> 8)
                suffix = out.decode('cp950')
                assert len(suffix) == len(cur)
                cand_order += 1
                pair = (head, suffix)
                dup_flag = '是' if pair in seen_pair else ''
                if pair not in seen_pair:
                    seen_pair[pair] = len(rows) + 1
                full = head + suffix
                rows.append([
                    len(rows) + 1, head, f'{b5:04X}', cand_order, suffix, len(suffix),
                    full, len(full), w_off, w_off + len(cur), dup_flag,
                ])
                w_off += len(cur)
                full_txt_lines.append(full)
                suffix_lens[len(suffix)] += 1
                total_u16_consumed += len(cur)
                cur = []
            else:
                cur.append(w)
        assert not cur, f'unterminated phrase in head group {head}'
        assert w_off == en, f'group u16 end mismatch for head {head}: {w_off} != {en}'

    assert total_u16_consumed == len(phr_u16), 'consumed u16 count must equal LCPHRASE u16 count'
    dup_details = []
    pair_first_seq = {}
    for r in rows:
        pair = (r[1], r[4])
        if pair in pair_first_seq:
            dup_details.append({'head': pair[0], 'suffix': pair[1], 'first_seq': pair_first_seq[pair], 'dup_seq': r[0]})
        else:
            pair_first_seq[pair] = r[0]

    stats = {
        'lcptr_total_u32_pairs': len(ents),
        'lcptr_header_dummy_entry': list(ents[0]),
        'lcptr_sentinel_entry': list(ents[-1]),
        'trigger_head_characters': len(ents) - 2,
        'non_han_head_characters': sum(1 for e in ents[1:-1] if not is_han(bytes([e[0] >> 8, e[0] & 0xFF]).decode('cp950'))),
        'total_association_records': len(rows),
        'unique_head_suffix_pairs': len(seen_pair),
        'unique_suffix_strings': len({r[4] for r in rows}),
        'unique_full_phrase_strings': len({r[6] for r in rows}),
        'duplicate_pair_records_count': len(dup_details),
        'duplicate_pair_details': dup_details,
        'suffix_char_length_dist': dict(sorted(suffix_lens.items())),
        'full_phrase_char_length_dist': dict(sorted(collections.Counter(r[7] for r in rows).items())),
        'lcphrase_u16_word_count': len(phr_u16),
        'lcphrase_sentinel_u16_index_matches_file_size': True,
        'all_groups_end_on_phrase_boundary_and_cover_lcphrase_exactly': True,
    }
    return rows, full_txt_lines, stats


def write_tsv(path, header, rows):
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:
        f.write('\t'.join(header) + '\r\n')
        for r in rows:
            f.write('\t'.join(str(x) for x in r) + '\r\n')


def main():
    here = Path(__file__).resolve().parent
    default_base = here.parent
    ap = argparse.ArgumentParser(description='Decode Win95 Traditional Chinese Phon/Chajei tables and LC association lexicon')
    ap.add_argument('--input-dir', type=Path, required=True, help='Directory containing your own locally extracted CHT .ime/.tbl files (outside Git repo)')
    ap.add_argument('--out-dir', type=Path, required=True, help='Output directory for generated TSV/TXT/JSON tables (outside Git repo recommended)')
    ap.add_argument('--iso', type=Path, default=None, help='Optional path to source Windows_95.iso for SHA-256 record')
    ap.add_argument('--rar', type=Path, default=None, help='Optional path to source media_iso.rar for SHA-256 record')
    args = ap.parse_args()
    orig_dir = args.input_dir
    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    pho_cfg, pho_recs, pho_char_rows, pho_code_rows, pho_txt, pho_stats, p0, p1, p2 = parse_phon(orig_dir)
    cha_cfg, cha_recs, cha_code_rows, cha_txt, cha_stats, c0, c1, c2 = parse_chajei(orig_dir)
    lc_rows, lc_txt, lc_stats = parse_lc_association(orig_dir)

    write_tsv(
        out_dir / 'phon_codes.tsv',
        ['序号', 'PHONCODE位置索引', '注音编码', '注音符号索引', '字符', '字符类别', 'Big5十六进制', 'PHONCODE原始u16', 'bit15首选标记', '同码表内顺序', 'PHON表记录桶号'],
        [[r['seq'], r['pos'], r['code'], r['idx_str'], r['ch'], r['cat'], r['big5_hex'], r['raw_u16'], '是' if r['primary'] else '否', r['code_order'], r['bucket']] for r in pho_recs],
    )
    write_tsv(
        out_dir / 'phon_char_codes.tsv',
        ['序号', '字符', '字符类别', 'Big5十六进制', '不重复编码数', '反查全部编码(首选优先)', '全部编码(表内首见序)', '首选注音编码'],
        pho_char_rows,
    )
    write_tsv(
        out_dir / 'phon_code_table.tsv',
        ['序号', '注音编码', '键索引序列(去空槽)', '注音符号键数', '候选字数', '候选字列表(表内顺序)'],
        pho_code_rows,
    )
    (out_dir / 'phon_code_list.txt').write_text('\n'.join(pho_txt) + '\n', encoding='utf-8')

    write_tsv(
        out_dir / 'chajei_codes.tsv',
        ['序号', 'ACODE位置索引', '仓颉编码(字母)', '字根序列', '键索引序列', '码长', '字符', '字符类别', 'Big5十六进制', '同码表内顺序', 'A15桶号'],
        [[r['seq'], r['pos'], r['code'], r['roots'], r['idx_str'], r['key_len'], r['ch'], r['cat'], r['big5_hex'], r['code_order'], r['bucket_u2']] for r in cha_recs],
    )
    write_tsv(
        out_dir / 'chajei_code_table.tsv',
        ['序号', '仓颉编码(字母)', '字根序列', '码长', '候选字数', '候选字列表(表内顺序)'],
        cha_code_rows,
    )
    (out_dir / 'chajei_code_list.txt').write_text('\n'.join(cha_txt) + '\n', encoding='utf-8')

    write_tsv(
        out_dir / 'lc_association.tsv',
        ['序号', '触发前字', '触发前字Big5', '组内候选序', '联想后缀', '后缀字数', '组合全词(前字+后缀)', '全词字数', '本条LCPHRASE起始u16索引', '本条LCPHRASE结束u16索引_不含', '是否重复记录'],
        lc_rows,
    )
    (out_dir / 'lc_association_phrases.txt').write_text('\n'.join(lc_txt) + '\n', encoding='utf-8')

    source_files = [
        'phon.ime', 'chajei.ime', 'uniime.dll',
        p0, p1, p2, c0, c1, c2, 'lcptr.tbl', 'lcphrase.tbl',
    ]
    sources = {}
    for name in source_files:
        p = orig_dir / name
        sources[name] = {'bytes': p.stat().st_size, 'sha256': sha256_file(p)}
    for meta_name in ('ime.inf', 'layout.inf'):
        p = out_dir / 'metadata' / meta_name
        if p.exists():
            sources[f'metadata/{meta_name}'] = {'bytes': p.stat().st_size, 'sha256': sha256_file(p)}

    report = {
        'source_media': {
            'archive': 'media_iso.rar',
            'iso_name': 'Windows_95.iso',
            'iso_sha256': sha256_file(args.iso) if args.iso else None,
            'rar_sha256': sha256_file(args.rar) if args.rar else None,
            'iso9660_volume_id': 'WIN95',
            'iso9660_volume_sectors_2048B': 31215,
            'iso9660_creation_datetime_field': '2009-07-06 00:00:00 (ISO9660卷描述符时间，显示镜像后期重打包；系统文件本身为1995年)',
            'system_version': 'Microsoft Windows 95 繁体中文版 RTM，版本号 4.00.950',
            'locale_lcid': '0x0404 (1028，繁体中文 台湾)',
            'readme_date_text': 'README.TXT 落款 1995 年 10 月',
            'cab_file_date': '1995-11-07',
            'layout_inf_cab_date': '1995-10-05',
            'kernel32_file_version': '4.00.950',
            'kernel32_pe_timestamp_utc': '1995-09-17 04:31:11',
            'ime_inf_version_mapping': '[WIN95_4_0_IME] 中 PHON.IME 与 CHAJEI.IME 均为 4.0',
            'imeinquire_constants': 'ImeInquire 写入常量 param_1[1]=0x0004000E、param_1[2]=0x389、param_1[4]=0x00010002、param_1[5]=3',
        },
        'install_and_registry': {
            'phon_layout_id': 'E0010404',
            'phon_layout_text': '注音',
            'phon_ime_file': 'PHON.IME',
            'chajei_layout_id': 'E0020404',
            'chajei_layout_text': '倉頡',
            'chajei_ime_file': 'CHAJEI.IME',
            'destination_dirs': {
                'IME_Phon': 11, 'IME_Phon_Tbl': 11, 'IME_Chajei': 11, 'IME_Chajei_tbl': 11,
                'Basic_IME_System_Files': 11, 'IME_INF_FILE': 17,
                'dir_11_meaning': 'C:\\WINDOWS\\SYSTEM（GetSystemDirectoryA）',
                'dir_17_meaning': 'C:\\WINDOWS\\INF',
            },
            'layout_inf_source': {
                'source_names': '所有 CAB 源名均为 "Windows 95 CD-ROM"（单张光盘，非软盘介质）',
                'cab_14_win95_15.cab': ['phon.ime', 'chajei.ime', 'uniime.dll'],
                'cab_15_win95_16.cab': ['phon.tbl', 'phonptr.tbl', 'phoncode.tbl', 'a15.tbl', 'a234.tbl', 'acode.tbl', 'lcptr.tbl', 'lcphrase.tbl'],
            },
            'user_dictionary': '运行时用户自造词通过注册表 "User Dictionary" 指定的外部 .tbl 路径加载（FUN_1000a3a7），安装介质未预置用户词库',
        },
        'pe_build_timestamps_utc': {
            'phon.ime': '1995-09-25 22:21:25',
            'chajei.ime': '1995-09-25 22:27:18',
            'uniime.dll': '1995-09-28 15:13:29',
        },
        'disassembly_evidence': {
            'toolchain': 'Ghidra 12.2 headless (OpenJDK 25)，脚本 scripts/DecompIme.java；完整 C 反编译文本保存在本地 decomp/ 目录',
            'phon.ime': {
                'image_base': '0x10000000',
                'FUN_10001605': '加载 RT_RCDATA 资源 0x100 到 +0x50c、资源 0x110 到 +0x1dc，计算 bits_per_key(+0x508)、key_mask(+0x4f4)、stride(+0x4fc)、full_mask(+0x4f8)',
                'ImeConversionList': '0x1000a060：mode 1 调 FUN_10009930 正向查字，mode 2 对单双字节字符调 FUN_10009bb5 反查编码',
                'FUN_10009bb5': '0x10009bb5：反查核心；线性扫描 PHONCODE(+0x21c) 匹配 (u16|0x8000)，经 FUN_10009aa4 找 PHONPTR 桶号 b，再从 PHON.TBL(+0x1dc) 读 stride*b 处 u32 & full_mask，循环 max_keys 次取 key_mask 索引 +0x540 键标签表并右移 bits；bit15=1 且非首个候选时与第 0 号候选交换到最前',
                'FUN_10009aa4': '0x10009aa4：在 u16 桶偏移数组中二分/顺序查找 pos 所属区间下标',
                'FUN_1000e530': '0x1000e530：把注音符号序列按 DAT_100152c0 槽位类别表（声母0/介音1/韵母2/声调3）放入 local_c 槽位后打包为整数',
                'FUN_100028c0': '0x100028c0：当上屏结果长度 param_3 == 2（1 个双字节字）时调用 UNIIME.DLL!UniSearchPhrasePredictionA(0x3b6, ...) 触发逐字联想',
            },
            'chajei.ime': {
                'image_base': '0x10000000',
                'ImeConversionList': '0x10009e89：mode 1 调 FUN_10009700，mode 2 调 FUN_10009985',
                'FUN_10009985': '0x10009985：反查核心；在 ACODE(+0x21c) 中找等于 Big5 码的 pos，用 FUN_10009874 在 A15(+0x1dc, 按730个u16解释) 找桶号 u2，再按 local_38 = (A234[pos]<<5)|((u2//27)<<20) 组合，若 slot3 掩码为空则填入 (u2%27) 到对应位，最终按 5×5bit MSB→LSB 输出 +0x540 字根标签',
                'FUN_10009874': '0x10009874：同 FUN_10009aa4 的 u16 区间下标查找',
                'FUN_1000f423': '0x1000f423：正向查字；用 A15 桶范围 [A15[b], A15[b+1]) 切片 A234(+0x1fc) 与 ACODE(+0x21c)，按 local_24 过滤相同编码的候选字（? 通配符跳过比较）',
                'FUN_10002880': '0x10002880：与注音相同，上屏单字时调用 UniSearchPhrasePredictionA(0x3b6, ...) 触发联想',
            },
            'uniime.dll': {
                'image_base': '0x7e5a0000',
                'UniSearchPhrasePredictionA': '0x7e5a4ca2（导出序号 16）：要求 param_1==0x3b6 且 param_3==2；local_c=(lead<<8)|trail，在 LCPTR.TBL 内存映射中二分查找 u16 键，取 [puVar3[1], puVar3[3])（本项起始 u16 下标到下一项起始下标）调 FUN_7e5a49c0',
                'FUN_7e5a49c0': '0x7e5a49c0：LCPHRASE.TBL 按 u16 数组读取；w & 0x8000 == 0 表示一个词组结束（该字补 |0x8000 后输出，其余字原值输出）；写入候选缓冲前做 16 位字节交换，还原为大端 Big5 字节对',
                'FUN_7e5a4ece': '0x7e5a4ece：GetSystemDirectoryA 拼路径打开系统目录下文件并 CreateFileMappingA（映射对象名直接用文件名 LCPTR.TBL / LCPHRASE.TBL），记录文件大小到 DAT_7e5a6228',
                'FUN_7e5a5108': '0x7e5a5108：初始化时依次映射 DAT_7e5a6230 起的 2 个表名（LCPTR.TBL、LCPHRASE.TBL）',
            },
        },
        'tbl_format_notes': {
            'character_encoding': '所有 Big5 字符与词组均为 Big5（中文 Windows 繁体代码页 CP950/Big5），不是 GBK',
            'phon': {
                'PHON.TBL': '1,314 条定长 3 字节位打包记录（首末 2 条为 0xFF 填充哨兵记录，有效码桶 1,312 个）；每条含 4 槽 × 6bit，MSB→LSB 对应输出位置 0..3，非零槽索引查键标签表（1..21 声母、22..24 介音、25..37 韵母、38..42 声调：ˉˊˇˋ˙），0 槽为占位',
                'PHONPTR.TBL': '1,314 个 u16 起始位置下标，非空桶切片 [ptr[b], next_ptr) 恰好无重叠覆盖 PHONCODE.TBL 全部 14,070 项',
                'PHONCODE.TBL': '14,070 个 u16；真实 Big5 码 = v | 0x8000（Big5 首字节恒 >=0xA1 故 bit15 本为1，被用作首选编码标记）；bit15 在 v 中为 1 表示该条为该字反查首选编码',
            },
            'chajei': {
                'A15.TBL': '1,460 字节 = 730 个 u16（729 个 27×27 双键前缀桶的起始下标 + 末尾哨兵 13168），索引指向 A234/ACODE 的平行元素位置',
                'A234.TBL': '26,336 字节 = 13,168 个 u16，与 ACODE 一一对应的剩余位打包值',
                'ACODE.TBL': '26,336 字节 = 13,168 个 u16 Big5 字符码（每字唯一出现一次，按编码槽位序排列）',
            },
            'lc_association': {
                'LCPTR.TBL': '16,080 字节 = 4,020 × (u16 big5_code, u16 start_u16_idx)；索引 0 为哑元 (0,0)，索引 1..4018 为 4,018 个触发前字，索引 4019 为结束哨兵 (0xFFFF, 61479)',
                'LCPHRASE.TBL': '122,958 字节 = 61,479 个 u16；变长编码的字流，词尾字 bit15=0，非词尾字 bit15=1；每词 u16 槽位数等于词字数（注意：这是后缀词串自身的字数，不含触发前字）',
            },
        },
        'phon_config': pho_cfg,
        'chajei_config': cha_cfg,
        'phon_stats': pho_stats,
        'chajei_stats': cha_stats,
        'lc_association_stats': lc_stats,
        'sources': sources,
        'comparison_with_other_versions_performed': False,
    }

    (out_dir / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({'phon': pho_stats, 'chajei': cha_stats, 'lc_association': lc_stats}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
