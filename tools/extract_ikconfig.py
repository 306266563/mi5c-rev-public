#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract_ikconfig.py — 从内核镜像里抠出 IKCONFIG 配置。

AOSP 内核把 .config 压成 gzip 存在两个标记之间：
    IKCFG_ST ... <gzip 流> ... IKCFG_ED
zlib.decompress(blob, 31) 自动识别 gzip。

用法：
    python extract_ikconfig.py kernel.bin [out.txt]
不写 out 时打到 stdout。
"""
import sys
import zlib

ST = b'IKCFG_ST'
ED = b'IKCFG_ED'


def extract(data):
    i = data.find(ST)
    if i < 0:
        raise SystemExit('IKCFG_ST not found')
    j = data.find(ED, i)
    if j < 0:
        raise SystemExit('IKCFG_ED not found')
    blob = data[i + len(ST):j]
    return zlib.decompress(blob, 31)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    data = open(sys.argv[1], 'rb').read()
    cfg = extract(data)
    if len(sys.argv) > 2:
        with open(sys.argv[2], 'wb') as f:
            f.write(cfg)
        print('wrote %d bytes to %s' % (len(cfg), sys.argv[2]))
    else:
        sys.stdout.buffer.write(cfg)


if __name__ == '__main__':
    main()
