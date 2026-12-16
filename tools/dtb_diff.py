#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dtb_diff.py — 比较两份 dts，列出差异行。

用法：
    python dtb_diff.py a.dts b.dts
"""
import difflib
import sys


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    a = open(sys.argv[1], encoding='utf-8', errors='replace').read().splitlines()
    b = open(sys.argv[2], encoding='utf-8', errors='replace').read().splitlines()
    for line in difflib.unified_diff(a, b, fromfile=sys.argv[1], tofile=sys.argv[2], n=2, lineterm=''):
        sys.stdout.buffer.write((line + '\n').encode('utf-8', 'replace'))


if __name__ == '__main__':
    main()
