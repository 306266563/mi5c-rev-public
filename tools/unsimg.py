#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""unsimg.py — 解 Android sparse 镜像（含小米私有 chunk type 0xCAC3）。

用法：
    python unsimg.py sparse.img out.raw

格式（AOSP sparse）：
    header 28 字节: magic(4) major(2) minor(2) file_hdr_sz(2) chunk_hdr_sz(2)
                    blk_sz(4) total_blks(4) total_chunks(4)
    chunk header 12 字节: type(2) reserved(2) chunk_sz(4) total_sz(4)
      type 0xCAC1 = RAW
      type 0xCAC2 = FILL
      type 0xCAC3 = CRCs + RAW（小米私有，跳过 CRC 后按 RAW 读）
      type 0xCAC4 = CRCs
    magic = 0xED26FF3A，小端。

已知坑：
  1) 标准 simg2img 不认 0xCAC3；本脚本直接跳过 4 字节 CRC 头按 raw 写。
  2) chunk 的数据是 total_sz 字节，含 12 字节头；RAW 数据长度 = chunk_sz * blk_sz。
"""
import struct
import sys

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_CRC_RAW = 0xCAC3
CHUNK_CRC = 0xCAC4

HDR = struct.Struct('<IHHHHIII')
CH = struct.Struct('<HHII')


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, 'rb') as f, open(dst, 'wb') as g:
        h = HDR.unpack(f.read(28))
        magic, major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks = h
        if magic != SPARSE_MAGIC:
            raise SystemExit('not sparse: magic=0x%08X' % magic)
        for i in range(total_chunks):
            typ, _res, chunk_sz, total_sz = CH.unpack(f.read(12))
            if typ == CHUNK_RAW:
                g.write(f.read(chunk_sz * blk_sz))
            elif typ == CHUNK_CRC_RAW:
                f.read(4)  # CRC 头
                g.write(f.read(chunk_sz * blk_sz))
            elif typ == CHUNK_FILL:
                f.read(4)
                g.write(f.read(4) * (chunk_sz * blk_sz // 4))
            elif typ == CHUNK_CRC:
                f.read(total_sz - 12)
            else:
                raise SystemExit('unknown chunk type 0x%04X at chunk %d' % (typ, i))
    print('done: %s (%d blocks, %d chunks)' % (dst, total_blks, total_chunks))


if __name__ == '__main__':
    main()
