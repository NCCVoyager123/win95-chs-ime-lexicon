#!/usr/bin/env python3
import argparse
import collections
import hashlib
import json
import struct
from pathlib import Path

KEY_TO_ZHUYIN = {
    '1': 'ㄅ', 'q': 'ㄆ', 'a': 'ㄇ', 'z': 'ㄈ',
    '2': 'ㄉ', 'w': 'ㄊ', 's': 'ㄋ', 'x': 'ㄌ',
    'e': 'ㄍ', 'd': 'ㄎ', 'c': 'ㄏ',
    'r': 'ㄐ', 'f': 'ㄑ', 'v': 'ㄒ',
    '5': 'ㄓ', 't': 'ㄔ', 'g': 'ㄕ', 'b': 'ㄖ',
    'y': 'ㄗ', 'h': 'ㄘ', 'n': 'ㄙ',
    'u': 'ㄧ', 'j': 'ㄨ', 'm': 'ㄩ',
    '8': 'ㄚ', 'i': 'ㄛ', 'k': 'ㄜ', ',': 'ㄝ',
    '9': 'ㄞ', 'o': 'ㄟ', 'l': 'ㄠ', '.': 'ㄡ',
    '0': 'ㄢ', 'p': 'ㄣ', ';': 'ㄤ', '/': 'ㄥ',
    '-': 'ㄦ',
}
KEY_TO_TONE = {'6': 'ˊ', '3': 'ˇ', '4': 'ˋ', '7': '˙'}
KEY_TO_ZHUYIN_ALL = {**KEY_TO_ZHUYIN, **KEY_TO_TONE}
ZHUYIN_SYMBOLS = set(KEY_TO_ZHUYIN.values())

CANGJIE_ROOTS = {
    'a': '日', 'b': '月', 'c': '金', 'd': '木', 'e': '水', 'f': '火',
    'g': '土', 'h': '竹', 'i': '戈', 'j': '十', 'k': '大', 'l': '中',
    'm': '一', 'n': '弓', 'o': '人', 'p': '心', 'q': '手', 'r': '口',
    's': '尸', 't': '廿', 'u': '山', 'v': '女', 'w': '田', 'y': '卜',
}


def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def is_han(ch):
    o = ord(ch)
    return (0x4E00 <= o <= 0x9FFF) or (0x3400 <= o <= 0x4DBF) or (0xF900 <= o <= 0xFAFF)


def parse_mb(path):
    d = Path(path).read_bytes()
    assert d[:8] == b'95.01\x00\x00\x00', f'bad magic in {path}'
    flags = struct.unpack_from('<4I', d, 8)
    nsec = struct.unpack_from('<I', d, 0x14)[0]
    assert nsec == 7
    assert struct.unpack_from('<I', d, 0x88)[0] == len(d) + 7
    descriptors = {}
    prev_end = 0x8C
    for i in range(nsec):
        field0, sec_id, start, size = struct.unpack_from('<4I', d, 0x18 + 16 * i)
        assert sec_id == i + 1
        assert start == prev_end, f'section {sec_id} not contiguous'
        assert start + size <= len(d)
        descriptors[sec_id] = {
            'field0': field0, 'id': sec_id, 'start': start, 'size': size, 'end': start + size,
        }
        prev_end = start + size
    assert prev_end == len(d), 'sections do not end exactly at EOF'
    for sid in range(2, 8):
        desc = descriptors[sid]
        assert desc['field0'] == desc['start'] + sid - 1

    s1 = descriptors[1]['start']
    name_gbk = d[s1:s1 + 0x80].split(b'\x00')[0].decode('gbk')
    code_slot_width = struct.unpack_from('<H', d, s1 + 0x80)[0]
    group_count = struct.unpack_from('<H', d, s1 + 0x82)[0]
    key_alphabet = d[s1 + 0x84:s1 + 0x84 + group_count].decode('ascii')

    s3_start = descriptors[3]['start']
    s3_first_u32, s3_nrec = struct.unpack_from('<2I', d, s3_start)
    assert s3_first_u32 == descriptors[4]['size'] // code_slot_width
    s3_ranges = [
        struct.unpack_from('<3I', d, s3_start + 8 + i * 12)
        for i in range(s3_nrec)
    ]
    assert 8 + s3_nrec * 12 == descriptors[3]['size']

    s4_start = descriptors[4]['start']
    s4_slots = descriptors[4]['size'] // code_slot_width
    slot_codes = [
        d[s4_start + i * code_slot_width:s4_start + (i + 1) * code_slot_width]
        .split(b'\x00')[0].decode('ascii')
        for i in range(s4_slots)
    ]
    char_reverse_code = {}
    for f0, lo, hi in s3_ranges:
        for v in range(lo, hi + 1):
            idx = f0 - lo + v
            if 0 <= idx < s4_slots and slot_codes[idx]:
                try:
                    ch = bytes([v >> 8, v & 0xFF]).decode('gbk')
                    char_reverse_code[ch] = slot_codes[idx]
                except UnicodeDecodeError:
                    pass

    s6_start = descriptors[6]['start']
    s6_first_u32 = struct.unpack_from('<I', d, s6_start)[0]
    first_char_group_map = list(d[s6_start + 4:s6_start + 0x84])

    s7_start = descriptors[7]['start']
    s7_end = descriptors[7]['end']
    pos = s7_start
    entries = []
    while pos < s7_end:
        l = d[pos]
        pos += 1
        code_bytes = d[pos:pos + l]
        pos += l
        code = code_bytes.decode('ascii')
        assert 0 < l <= 8 and all(c in key_alphabet for c in code)
        nc = d[pos]
        pos += 1
        phrase_bytes = d[pos:pos + nc * 2]
        pos += nc * 2
        text = phrase_bytes.decode('gbk')
        assert len(text) == nc
        entries.append((code, text))
    assert pos == s7_end
    assert len(entries) == descriptors[1]['field0'], (len(entries), descriptors[1]['field0'])

    char_codes = collections.defaultdict(list)
    same_code_count = collections.Counter()
    for code, text in entries:
        if code not in char_codes[text]:
            char_codes[text].append(code)
        same_code_count[code] += 1

    return {
        'sha256': hashlib.sha256(d).hexdigest(),
        'file_size': len(d),
        'flags_at_0x08': list(flags),
        'header_tail_u32_0x88': struct.unpack_from('<I', d, 0x88)[0],
        'sections': descriptors,
        'name_gbk': name_gbk,
        'code_slot_width': code_slot_width,
        'group_count': group_count,
        'key_alphabet': key_alphabet,
        'sec6_first_u32': s6_first_u32,
        'first_char_group_map_nonzero': sum(1 for x in first_char_group_map if x),
        'sec3_range_count': s3_nrec,
        'sec4_slot_count': s4_slots,
        'sec4_nonempty_slots': sum(1 for s in slot_codes if s),
        'char_reverse_code_count': len(char_reverse_code),
        'char_reverse_code': char_reverse_code,
        'entries': entries,
        'char_codes': char_codes,
        'same_code_total': same_code_count,
    }


def greedy_build(syllables, budget):
    out = ''
    for s in syllables:
        rem = budget - len(out)
        if rem <= 0:
            break
        out += s[:rem]
    return out


def reconstruct_syllables(word, code, budget, ch_codes):
    if any(ch not in ch_codes or not ch_codes[ch] for ch in word):
        return []
    choices = [ch_codes[ch] for ch in word]
    solutions = []

    def bt(i, cur, acc):
        if len(solutions) >= 2:
            return
        if i == len(choices):
            if cur == code:
                solutions.append(tuple(acc))
            return
        for s in choices[i]:
            add = s[:max(0, budget - len(cur))]
            nxt = cur + add
            if code.startswith(nxt) and len(nxt) <= len(code):
                bt(i + 1, nxt, acc + [s])

    bt(0, '', [])
    return solutions


def syllable_to_zhuyin(s):
    return ''.join(KEY_TO_ZHUYIN_ALL[c] for c in s)


def code_to_roots(code):
    return ''.join(CANGJIE_ROOTS.get(c, c) for c in code)


def write_tsv(path, header, rows):
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:
        f.write('\t'.join(header) + '\r\n')
        for r in rows:
            f.write('\t'.join(str(x) for x in r) + '\r\n')


def export_pho(parsed, out_dir):
    entries = parsed['entries']
    ch_codes = parsed['char_codes']
    budget = parsed['code_slot_width']
    assert budget == 6

    words_rows = []
    unique_rows = []
    seen_words = set()
    word_info = {}
    multi = [(i, c, p) for i, (c, p) in enumerate(entries) if len(p) > 1]
    assert len(multi) == 25933

    unique_ok = 0
    constructible = 0
    for seq, (mb_idx, code, word) in enumerate(multi, 1):
        sols = reconstruct_syllables(word, code, budget, ch_codes)
        assert sols, f'unreconstructable word {word} code {code}'
        constructible += 1
        syls = list(sols[0])
        assert greedy_build(syls, budget) == code
        uniq = len(sols) == 1
        if uniq:
            unique_ok += 1
        syl_codes_str = ' '.join(syls)
        full_zy = ' '.join(syllable_to_zhuyin(s) for s in syls)
        code_zy = syllable_to_zhuyin(code)
        uniq_label = '是' if uniq else '否'
        words_rows.append([seq, mb_idx, code, code_zy, word, len(word), syl_codes_str, full_zy, uniq_label])
        word_info[word] = (code, full_zy, uniq_label)
        if word not in seen_words:
            seen_words.add(word)
            unique_rows.append([len(unique_rows) + 1, code, code_zy, word, len(word), syl_codes_str, full_zy, uniq_label])

    assert len(unique_rows) == 25909
    write_tsv(
        out_dir / 'winpho_words.tsv',
        ['序号', '原表记录索引', '编码(code)', '编码逐键注音', '词组', '字数', '重建音节码', '完整注音(推定)', '注音唯一'],
        words_rows,
    )
    write_tsv(
        out_dir / 'winpho_words_unique.tsv',
        ['序号', '编码(code)', '编码逐键注音', '词组', '字数', '重建音节码', '完整注音(推定)', '注音唯一'],
        unique_rows,
    )

    singles = [(i, c, p) for i, (c, p) in enumerate(entries) if len(p) == 1]
    assert len(singles) == 14143
    seen_code_rank = collections.Counter()
    s_rows = []
    for seq, (mb_idx, code, ch) in enumerate(singles, 1):
        seen_code_rank[code] += 1
        cat = '注音符号' if ch in ZHUYIN_SYMBOLS else ('汉字' if is_han(ch) else '其他')
        s_rows.append([seq, mb_idx, code, syllable_to_zhuyin(code), ch, cat, seen_code_rank[code]])
    write_tsv(
        out_dir / 'winpho_single_chars.tsv',
        ['序号', '原表记录索引', '编码(code)', '编码注音', '字符', '类别', '同码候选序'],
        s_rows,
    )

    cmap_rows = []
    han_unique = 0
    for ch, codes in ch_codes.items():
        if len(ch) != 1:
            continue
        if is_han(ch):
            han_unique += 1
        cat = '注音符号' if ch in ZHUYIN_SYMBOLS else ('汉字' if is_han(ch) else '其他')
        zys = ' / '.join(syllable_to_zhuyin(c) for c in codes)
        cmap_rows.append([ch, cat, ' / '.join(codes), zys])
    write_tsv(
        out_dir / 'winpho_char_codes.tsv',
        ['字符', '类别', '全部编码(按表序)', '对应注音'],
        cmap_rows,
    )

    with open(out_dir / 'winpho_words.txt', 'w', encoding='utf-8') as f:
        for _, code, _, word, *_ in unique_rows:
            f.write(f'{code} {word}\n')

    return {
        'total_sec7_records': len(entries),
        'phrase_records': len(multi),
        'phrase_unique_words': len(unique_rows),
        'single_char_records': len(singles),
        'single_char_unique_strings': len(cmap_rows),
        'single_char_unique_han_chars': han_unique,
        'phrase_reconstructed_ok': constructible,
        'phrase_zhuyin_uniquely_determined': unique_ok,
    }


def export_cha(parsed, out_dir):
    entries = parsed['entries']
    ch_codes = parsed['char_codes']
    budget = parsed['code_slot_width']
    assert budget == 5

    words_rows = []
    unique_rows = []
    seen_words = set()
    word_info = {}
    multi = [(i, c, p) for i, (c, p) in enumerate(entries) if len(p) > 1]
    assert len(multi) == 25933

    exact_ok = 0
    exceptions = []
    for seq, (mb_idx, code, word) in enumerate(multi, 1):
        sols = reconstruct_syllables(word, code, budget, ch_codes)
        if sols:
            exact_ok += 1
            syls = list(sols[0])
            assert greedy_build(syls, budget) == code
            syl_str = ' '.join(syls)
        else:
            known = [f'{ch}={ch_codes[ch][0]}' if ch in ch_codes else f'{ch}=未收单字' for ch in word]
            syl_str = ' '.join(known)
            exceptions.append({'word': word, 'code': code, 'detail': '词中字符未收入单字表，编码按原表保留', 'chars': known})
        roots_str = code_to_roots(code)
        words_rows.append([seq, mb_idx, code, roots_str, word, len(word), syl_str])
        word_info[word] = (code, roots_str, syl_str)
        if word not in seen_words:
            seen_words.add(word)
            unique_rows.append([len(unique_rows) + 1, code, roots_str, word, len(word), syl_str])

    assert exact_ok + len(exceptions) == 25933
    assert len(unique_rows) == 25909
    write_tsv(
        out_dir / 'wincha_words.tsv',
        ['序号', '原表记录索引', '编码(code)', '编码字根对照', '词组', '字数', '逐字完整仓颉码'],
        words_rows,
    )
    write_tsv(
        out_dir / 'wincha_words_unique.tsv',
        ['序号', '编码(code)', '编码字根对照', '词组', '字数', '逐字完整仓颉码'],
        unique_rows,
    )

    singles = [(i, c, p) for i, (c, p) in enumerate(entries) if len(p) == 1]
    assert len(singles) == 13053
    seen_code_rank = collections.Counter()
    s_rows = []
    for seq, (mb_idx, code, ch) in enumerate(singles, 1):
        seen_code_rank[code] += 1
        cat = '汉字' if is_han(ch) else '其他'
        s_rows.append([seq, mb_idx, code, code_to_roots(code), ch, cat, seen_code_rank[code]])
    write_tsv(
        out_dir / 'wincha_single_chars.tsv',
        ['序号', '原表记录索引', '编码(code)', '编码字根对照', '字符', '类别', '同码候选序'],
        s_rows,
    )

    with open(out_dir / 'wincha_words.txt', 'w', encoding='utf-8') as f:
        for _, code, _, word, *_ in unique_rows:
            f.write(f'{code} {word}\n')

    return {
        'total_sec7_records': len(entries),
        'phrase_records': len(multi),
        'phrase_unique_words': len(unique_rows),
        'single_char_records': len(singles),
        'single_char_unique_strings': len({p for _, _, p in singles}),
        'phrase_rule_exact_reconstructed': exact_ok,
        'phrase_rule_exceptions': exceptions,
    }, word_info


def main():
    ap = argparse.ArgumentParser(description='Decode WinPho / WinCha (.mb) phrase lexicons')
    ap.add_argument('--input-dir', type=Path, default=Path('./extracted'),
                    help='Directory containing your locally extracted winpho.mb and wincha.mb (optional: winpho.ime, wincha.ime)')
    ap.add_argument('--out-dir', type=Path, default=Path('./data'),
                    help='Output directory for TSV/TXT tables and report.json')
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    pho_path = args.input_dir / 'winpho.mb'
    cha_path = args.input_dir / 'wincha.mb'
    pho = parse_mb(pho_path)
    cha = parse_mb(cha_path)
    assert pho['name_gbk'] == '繁体注音'
    assert cha['name_gbk'] == '繁体仓颉'

    pho_stats = export_pho(pho, args.out_dir)
    cha_stats, cha_winfo = export_cha(cha, args.out_dir)

    pho_word_set = {p for c, p in pho['entries'] if len(p) > 1}
    cha_word_set = {p for c, p in cha['entries'] if len(p) > 1}
    assert pho_word_set == cha_word_set

    pho_winfo = {}
    for c, p in pho['entries']:
        if len(p) > 1 and p not in pho_winfo:
            sols = reconstruct_syllables(p, c, 6, pho['char_codes'])
            syls = list(sols[0])
            pho_winfo[p] = (c, ' '.join(syllable_to_zhuyin(s) for s in syls), '是' if len(sols) == 1 else '否')

    shared_rows = []
    for idx, word in enumerate(sorted(pho_word_set, key=lambda w: min(i for i, (c, p) in enumerate(pho['entries']) if p == w)), 1):
        pc, pzy, puniq = pho_winfo[word]
        cc, croots, csyl = cha_winfo[word]
        shared_rows.append([idx, word, len(word), pc, pzy, puniq, cc, csyl])
    write_tsv(
        args.out_dir / 'shared_words_winpho_wincha.tsv',
        ['序号', '词组', '字数', '繁体注音编码', '注音读音(推定)', '注音唯一', '繁体仓颉编码', '仓颉逐字码'],
        shared_rows,
    )

    for p in [args.out_dir / f for f in [
        'winpho_words.txt', 'wincha_words.txt',
        'winpho_words.tsv', 'winpho_words_unique.tsv', 'winpho_single_chars.tsv', 'winpho_char_codes.tsv',
        'wincha_words.tsv', 'wincha_words_unique.tsv', 'wincha_single_chars.tsv',
        'shared_words_winpho_wincha.tsv',
    ]]:
        assert p.exists() and p.stat().st_size > 0

    sources = {
        'winpho.mb': {'sha256': pho['sha256'], 'bytes': pho['file_size']},
        'wincha.mb': {'sha256': cha['sha256'], 'bytes': cha['file_size']},
    }
    for optional_name in ('winpho.ime', 'wincha.ime'):
        p = args.input_dir / optional_name
        if p.exists():
            sources[optional_name] = {'sha256': sha256_file(p)}

    report = {
        'sources': sources,
        'ime_inf_layouts': {
            'E00B0804': {'layout_text': '繁体注音输入法', 'ime_file': 'WINPHO.IME', 'mb_file': 'WINPHO.MB'},
            'E00A0804': {'layout_text': '繁体仓颉输入法', 'ime_file': 'WINCHA.IME', 'mb_file': 'WINCHA.MB'},
        },
        'winpho': {
            'mb_name_gbk': pho['name_gbk'],
            'code_slot_width': pho['code_slot_width'],
            'key_group_count': pho['group_count'],
            'key_alphabet': pho['key_alphabet'],
            'sections': list(pho['sections'].values()),
            'key_to_zhuyin_symbol': KEY_TO_ZHUYIN,
            'key_to_tone': KEY_TO_TONE,
            'stats': pho_stats,
        },
        'wincha': {
            'mb_name_gbk': cha['name_gbk'],
            'code_slot_width': cha['code_slot_width'],
            'key_group_count': cha['group_count'],
            'key_alphabet': cha['key_alphabet'],
            'sections': list(cha['sections'].values()),
            'cangjie_key_to_root_observed': CANGJIE_ROOTS,
            'stats': cha_stats,
        },
        'shared_phrase_text_set_identical': True,
        'shared_unique_words': len(pho_word_set),
        'phrase_code_rule': '按词中每字顺序依次拼接该字的完整编码前缀，直到总长达到预算（WinPho 6 键、WinCha 5 键）或字用完为止',
        'phrase_code_rule_verified': {
            'winpho': '25,933 / 25,933 条词组记录全部可由单字编码按预算规则重建',
            'wincha': f"{cha_stats['phrase_rule_exact_reconstructed']} / {cha_stats['phrase_records']} 条词组记录可精确重建；唯一例外为 這裏 → yymr（裏 未收入单字表）",
        },
        'rea_evidence': {
            'winpho.ime_sha256': '21dcbe8201cebb218ddee924e0b2357e760a39b174703fcca102de6e675893f9',
            'wincha.ime_sha256': '4901f075bc4859671bedade560999cb80cda9593191dd152b70485ed0dd3a9d2',
            'FUN_10004e30_reads_sec1_and_sec6': 'ev_7faa9cb48d0f15489e2b2cf5a44a0d56a01243b0ec5f3ef5d36bc9210fda729e',
            'FUN_10009f80_maps_sec7_by_char': 'ev_f5c4d8e846c1922b180d7326a77c8a7b188f3dca490fef394923a81f60df461d',
            'FUN_1000a520_code_record_scan': 'ev_13df37922b19f28a44c755eb42575cf5b35d406add67aae56535029d6039d9bc',
            'FUN_10009530_reads_2byte_chars': 'ev_3f8e433df7c0af03b6a4a2238b5a4399149bda58894fc7087f6840e58b0867f3',
            'FUN_1000a160_lookup_and_candidates': 'ev_ebfcd738447c6111ec79ff7cdb7da6fa307958983720522abb448391e1d8edae',
            'FUN_1000a850_sec3_char_to_index': 'ev_3e315e5c0c54c00b8425896ef8ecae66259a9d760e66df48414c03a74dca1f37',
            'FUN_10005050_emb_user_dict': 'ev_4b271c412f3210c6d6e2667f1b9fba10c20590ff39856e4937590515ca41c4fa',
            'wincha_WINCHA.MB_string': 'ev_2ee45e24bf998ba900b7f8e8f7b1345749e13fc9609a06e52ea91a38beeb7277',
        },
    }
    (args.out_dir / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({'winpho': pho_stats, 'wincha': cha_stats, 'shared_unique_words': len(pho_word_set)}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
