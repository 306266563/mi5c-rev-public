#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump_dtb.py — 把 boot.img 的 dtb 段（15 个 FDT 首尾相接）逐段转成可读 dts。

用法：
    python dump_dtb.py dtb.bin out_dir

产出：
    out_dir/dtb00.dts … dtbNN.dts
    out_dir/inventory.txt   # 每段：偏移 / 长度 / compatible 前缀计数

只依赖标准库。FDT 格式见 Devicetree Specification v0.3：
    header(40) = magic totalsize off_dt_struct off_dt_strings off_mem_rsvmap
                 version last_comp_version boot_cpuid_phys size_dt_strings size_dt_struct
    magic = 0xD00DFEED，全大端
"""
import os
import struct
import sys

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9

HDR = struct.Struct('>10I')


def _align4(n):
    return (n + 3) & ~3


def _cstr(buf, off):
    end = buf.index(b'\0', off)
    return buf[off:end].decode('utf-8', 'replace')


def parse_fdt(data):
    """返回 (root_name, props, children) 的树结构。"""
    (magic, totalsize, off_struct, off_strings, off_memreserve,
     version, last_comp, boot_cpuid, size_strings, size_struct) = HDR.unpack_from(data, 0)
    if magic != FDT_MAGIC:
        raise ValueError('bad FDT magic 0x%08X' % magic)

    structs = data
    p = off_struct
    stack = []
    root = None

    def read_u32(p):
        return struct.unpack_from('>I', structs, p)[0]

    while p < off_struct + size_struct:
        tok = read_u32(p)
        p += 4
        if tok == FDT_BEGIN_NODE:
            # 名字：直到 \0，再对齐 4
            name = _cstr(structs, p)
            p += _align4(len(name) + 1)
            node = {'name': name, 'props': {}, 'children': []}
            if stack:
                stack[-1]['children'].append(node)
            else:
                root = node
            stack.append(node)
        elif tok == FDT_END_NODE:
            stack.pop()
        elif tok == FDT_PROP:
            plen = read_u32(p)
            nameoff = read_u32(p + 4)
            p += 8
            pname = _cstr(data, off_strings + nameoff)
            val = data[p:p + plen]
            p += _align4(plen)
            if stack:
                stack[-1]['props'][pname] = val
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            break
        else:
            raise ValueError('bad FDT token %d @0x%x' % (tok, p - 4))
    return root


def fmt_value(buf):
    """尽量把属性值显示成 dtc 风格。"""
    if not buf:
        return ''
    if len(buf) % 4 == 0:
        vals = struct.unpack('>%dI' % (len(buf) // 4), buf)
        # 可打印字符串？
        s = buf.rstrip(b'\0')
        if s and all(0x20 <= c < 0x7f for c in s):
            return ' '.join('"%s"' % x for x in s.decode('ascii').split('\0') if x)
        out = []
        for i in range(0, len(vals), 1):
            out.append('<0x%x>' % vals[i])
        return ' '.join(out)
    return '<%s>' % ' '.join('%02x' % c for c in buf)


def emit(node, out, depth=0, path='/'):
    pad = '\t' * depth
    if depth == 0:
        out.append('/dts-v1/;\n')
        out.append('/ {\n')
    else:
        name = node['name'] if node['name'] else ''
        if path == '/':
            out.append('%s%s {\n' % (pad, path))
        else:
            out.append('%s%s {\n' % (pad, name))
    for k, v in node['props'].items():
        s = fmt_value(v)
        out.append('%s\t%s = %s;\n' % (pad, k, s))
    for c in node['children']:
        emit(c, out, depth + 1)
    out.append('%s};\n' % pad)


def split_fdts(data):
    """按 magic 切分，取各段长度（从头里的 totalsize）。"""
    segs = []
    i = 0
    n = len(data)
    while i < n - 4:
        if data[i:i + 4] == b'\xd0\x0d\xfe\xed':
            totalsize = struct.unpack_from('>I', data, i + 4)[0]
            segs.append((i, totalsize))
        i += 1
    return segs


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    dtb_path, out_dir = sys.argv[1], sys.argv[2]
    os.makedirs(out_dir, exist_ok=True)
    data = open(dtb_path, 'rb').read()
    segs = split_fdts(data)
    inv = []
    for idx, (off, size) in enumerate(segs):
        seg = data[off:off + size]
        try:
            root = parse_fdt(seg)
        except Exception as e:
            inv.append('# %d @0x%x size 0x%x PARSE-FAIL %s' % (idx, off, size, e))
            continue
        out = []
        emit(root, out)
        p = os.path.join(out_dir, 'dtb%02d.dts' % idx)
        with open(p, 'w', encoding='utf-8') as f:
            f.write('/* DTB #%d @ file 0x%x */\n' % (idx, off))
            f.write(''.join(out))
        inv.append('# %d @0x%x size 0x%x model=%r props=%d'
                   % (idx, off, size, root['props'].get('model', b'').decode('utf-8', 'replace'),
                      sum(1 for c in root['children'])))
    with open(os.path.join(out_dir, 'inventory.txt'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(inv) + '\n')
    print('\n'.join(inv))


if __name__ == '__main__':
    main()
