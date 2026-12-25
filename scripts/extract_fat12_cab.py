#!/usr/bin/env python3
"""Extract root-directory .cab files from FAT12 floppy images (read-only).

Usage:
    python3 scripts/extract_fat12_cab.py path/to/Disk*.img --out ./cabs

Output CAB files are written with lowercase filenames so multi-part cabinet
chains (e.g. win95_16.cab -> win95_17.cab) can find each other with cabextract.
"""
import argparse
import struct
from pathlib import Path


def extract_cabs_from_image(img_path: Path, out_dir: Path):
    d = img_path.read_bytes()
    if len(d) < 512 or d[510:512] != b'\x55\xaa':
        raise ValueError(f'{img_path}: not a boot-sector FAT12 floppy image')
    bps, spc, res, nfats, rootents, tot16, media, fatsec = struct.unpack_from('<HBHBHHBH', d, 11)
    if bps != 512 or fatsec == 0:
        raise ValueError(f'{img_path}: unsupported FAT12 parameters (bps={bps}, fatsec={fatsec})')
    root_start = (res + nfats * fatsec) * bps
    root_secs = (rootents * 32 + bps - 1) // bps
    data_start = root_start + root_secs * bps

    def fat_get(c):
        off = res * bps + c + c // 2
        v = d[off] | (d[off + 1] << 8)
        return (v >> 4 if c & 1 else v) & 0xFFF

    pos = root_start
    extracted = []
    while pos < root_start + root_secs * bps:
        e = d[pos:pos + 32]
        pos += 32
        if e[0] == 0:
            break
        if e[0] == 0xE5 or e[11] == 0x0F or (e[11] & 0x10):
            continue
        name = e[0:8].rstrip(b' ').decode('latin1')
        ext = e[8:11].rstrip(b' ').decode('latin1')
        fn = (name + ('.' + ext if ext else '')).lower()
        if not fn.endswith('.cab'):
            continue
        cl = struct.unpack_from('<H', e, 26)[0]
        sz = struct.unpack_from('<I', e, 28)[0]
        buf = bytearray()
        seen = set()
        while 2 <= cl < 0xFF8 and len(buf) < sz and cl not in seen:
            seen.add(cl)
            s = data_start + (cl - 2) * spc * bps
            buf += d[s:s + spc * bps]
            cl = fat_get(cl)
        if len(buf[:sz]) != sz:
            raise RuntimeError(f'{img_path}: truncated cluster chain for {fn} ({len(buf)}/{sz})')
        out_path = out_dir / fn
        out_path.write_bytes(buf[:sz])
        extracted.append((fn, sz))
    return extracted


def main():
    ap = argparse.ArgumentParser(description='Extract .cab files from FAT12 floppy images (read-only)')
    ap.add_argument('images', nargs='+', type=Path, help='FAT12 .img floppy image paths')
    ap.add_argument('--out', type=Path, default=Path('./cabs'), help='Output directory for CAB files')
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for img in args.images:
        items = extract_cabs_from_image(img, args.out)
        for fn, sz in items:
            print(f'{img.name}: {fn} ({sz} bytes) -> {args.out / fn}')


if __name__ == '__main__':
    main()
