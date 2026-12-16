#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""xref_str.py — 找字符串的 adrp+add 交叉引用（薄封装 a64lib.xref_adrp_add）。

用法：
    python xref_str.py <blob.bin> <base_hex> <string>
    python xref_str.py <blob.bin> <base_hex> --addr <0x...>

示例：
    python xref_str.py secondboot-payload.bin 0x6000000 skip-verify
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a64lib  # noqa: E402


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)
    blob = a64lib.Blob(sys.argv[1], int(sys.argv[2], 16))
    if sys.argv[3] == '--addr':
        target = int(sys.argv[4], 16)
    else:
        hits = a64lib.find_string(blob, sys.argv[3])
        if not hits:
            print('string not found')
            sys.exit(2)
        for h in hits:
            print('str @0x%x' % h)
        target = hits[0]
    xr = a64lib.xref_adrp_add(blob, target)
    print('xref @0x%x: %d hit(s)' % (target, len(xr)))
    for a in xr:
        print('  0x%x' % a)


if __name__ == '__main__':
    main()
