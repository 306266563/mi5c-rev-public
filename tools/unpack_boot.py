# -*- coding: utf-8 -*-
"""从 boot.img 里把各段拆出来。

小米 5C 的 boot 分区是 AOSP 标准 android boot image（`ANDROID!` 头），
但 realme/松果这边有几个自己的坑，都写在下面了。

用法：
    python unpack_boot.py boot.img out_dir

输出：
    out_dir/kernel.bin          kernel 段原样
    out_dir/ramdisk.cpio        ramdisk 段原样（可能是 gzip / lz4 / 裸 cpio）
    out_dir/boot-header.txt     头部字段的十六进制转储与解码结果
    out_dir/cmdline.txt         cmdline 原文

已知坑（本项目踩过）：
  1) 老版本头（version 0）的 `page_size` 默认 2048，不是 4096；
     段起始按 page 对齐而不是直接接在头后面。
  2) `kernel_size` / `ramdisk_size` 是「未压缩段的大小」，但段里放的
     往往是压缩流 —— 解压后长度可能远大于字段值，别拿字段当解压后长度。
  3) 小米5C 的 boot.img 段偏移相对 page 对齐，个别机型 ramdisk 用了
     Android 专有的 lz4 legacy 格式（magic 0x184C2102），gzip 打不开。
"""
import os
import struct
import sys
import zlib

MAGIC = b"ANDROID!"
BOOT_MAGIC_SIZE = 8


def parse_header(data):
    """AOSP boot_img_hdr_v0/v1/v2 的公共前缀。

    布局（小端）：
      0x00 magic[8]  "ANDROID!"
      0x08 kernel_size      u32
      0x0C kernel_addr      u32
      0x10 ramdisk_size     u32
      0x14 ramdisk_addr     u32
      0x18 second_size      u32
      0x1C second_addr      u32
      0x20 tags_addr        u32
      0x24 page_size        u32
      0x28 header_version   u32   （v0 时这里是 dt_size，需要看 0x28 的实际值判断）
      0x2C os_version       u32
      0x30 name[16]
      0x40 cmdline[512]
      0x240 id[8]                   （v0 的 id，与 secondboot 的 memcmp 有关）
      0x248 extra_cmdline[1024]
    """
    if data[:BOOT_MAGIC_SIZE] != MAGIC:
        raise SystemExit("不是 android boot image：magic = %r" % data[:8])
    h = {}
    (h["kernel_size"], h["kernel_addr"], h["ramdisk_size"], h["ramdisk_addr"],
     h["second_size"], h["second_addr"], h["tags_addr"], h["page_size"],
     h["field_28"], h["os_version"]) = struct.unpack_from("<10I", data, 8)
    h["name"] = data[0x30:0x40].split(b"\x00")[0].decode("utf-8", "replace")
    h["cmdline"] = data[0x40:0x240].split(b"\x00")[0].decode("utf-8", "replace")
    h["id"] = data[0x240:0x248]
    h["extra_cmdline"] = data[0x248:0x648].split(b"\x00")[0].decode("utf-8", "replace")
    ps = h["page_size"]
    if ps not in (2048, 4096, 8192, 16384, 32768, 65536):
        # 头里 page_size 非法时按 2048 兜底（老版本约定）
        h["page_size_warn"] = "page_size=%d 非法，按 2048 兜底" % ps
        ps = 2048
        h["page_size"] = ps
    return h


def align_up(n, a):
    return (n + a - 1) // a * a


def split(data):
    h = parse_header(data)
    ps = h["page_size"]
    off = align_up(ps, ps)            # 头本身占一页
    k_off = off
    k_end = off + align_up(h["kernel_size"], ps)
    r_off = k_end
    r_end = r_off + align_up(h["ramdisk_size"], ps)
    s_off = r_end
    s_end = s_off + align_up(h["second_size"], ps)
    seg = {
        "kernel": data[k_off:k_off + h["kernel_size"]],
        "ramdisk": data[r_off:r_off + h["ramdisk_size"]],
        "second": data[s_off:s_off + h["second_size"]] if h["second_size"] else b"",
    }
    return h, seg, (k_off, r_off, s_off)


def gzip_or_raw(blob, name):
    """返回 (解压结果或 None, 说明)。"""
    if not blob:
        return None, "空段"
    if blob[:4] == b"PK\x03\x04":
        return None, "%s 是 zip（不认识）" % name
    if blob[:2] == b"\x1f\x8b":
        try:
            return zlib.decompress(blob, 31), "gzip"
        except zlib.error as e:
            return None, "gzip 解压失败：%s" % e
    if blob[:4] == b"\x02\x21\x4c\x18":
        return None, "lz4 legacy（需 lz4 库，见 README）"
    if blob[:6] == b"\xfd7zXZ\x00":
        return None, "xz"
    if blob[:4] == b"\x04\x22\x4d\x18" or blob[:4] == b"\x1b\x4c\x5d\x00":
        return None, "lz4 帧 / lzo"
    # 裸 cpio（newc）
    if blob[:6] == b"070701" or blob[:6] == b"070702":
        return blob, "raw newc cpio"
    return None, "未知格式（前 8 字节 %s）" % blob[:8].hex()


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 1
    src, outdir = argv
    with open(src, "rb") as f:
        data = f.read()
    h, seg, offs = split(data)
    os.makedirs(outdir, exist_ok=True)

    lines = ["# boot.img 头字段（十六进制）", ""]
    for k, v in h.items():
        if isinstance(v, bytes):
            lines.append("%-16s %s (%r)" % (k, v.hex(), v))
        elif isinstance(v, int) and k.endswith(("size", "addr", "page_size",
                                                "field_28", "os_version")):
            lines.append("%-16s 0x%08x  (%d)" % (k, v, v))
        else:
            lines.append("%-16s %r" % (k, v))
    lines += ["", "段文件偏移（未经 page 对齐的是头内记录值）："]
    for nm, o in zip(("kernel", "ramdisk", "second"), offs):
        lines.append("  %-8s @0x%x" % (nm, o))
    with open(os.path.join(outdir, "boot-header.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(outdir, "cmdline.txt"), "w", encoding="utf-8") as f:
        f.write(h["cmdline"] + "\n")
        if h["extra_cmdline"]:
            f.write("extra_cmdline: " + h["extra_cmdline"] + "\n")

    for nm, blob in seg.items():
        if not blob:
            continue
        path = os.path.join(outdir, nm + ".bin")
        with open(path, "wb") as f:
            f.write(blob)
        dec, why = gzip_or_raw(blob, nm)
        print("%-8s %d 字节 -> %s（%s）" % (nm, len(blob), path, why))
        if dec:
            dpath = os.path.join(outdir, nm + ".unpacked")
            with open(dpath, "wb") as f:
                f.write(dec)
            print("         解出 %d 字节 -> %s" % (len(dec), dpath))
    print("头信息 -> %s" % os.path.join(outdir, "boot-header.txt"))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main(sys.argv[1:]))
