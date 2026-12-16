# -*- coding: utf-8 -*-
"""给裸 AArch64 镜像做量化画像：解码率、代码/数据段边界、函数起点数量。

这个脚本不猜、不做启发式意会，只输出可复算的数字。
对着一个「这是代码还是数据」说不清楚的二进制，先用它量一遍。

用法：
    python a64_scan.py <blob> <base_hex> [--json]

输出内容：
    1. 全镜像每 4KB 一页的解码率（a64lib.dis 能解的指令占比）
    2. 连续「高解码率页」构成的代码区（>=75% 且连续 >=64KB）
    3. 全镜像里 stp/ldr/bl 这三类高频指令的实际计数
    4. 函数起点（stp x29,x30,[sp,#-imm]! 或 sub sp,sp,#imm）的数量

坑：小端裸镜像里数据区（字符串表、压缩过的片、BSS 全 0）会让整体解码率
掉到 30% 附近，别拿全镜像平均解码率判断「是不是代码」，要按页看。
"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from a64lib import Blob, dis, is_prologue  # noqa: E402

PAGE = 4096
CODE_MIN = 0.75
RUN_MIN = 64 * 1024


def page_ratio(blob, off, size):
    ok = 0
    n = 0
    for k in range(0, size, 4):
        if off + k + 4 > len(blob.data):
            break
        n += 1
        w = struct.unpack_from("<I", blob.data, off + k)[0]
        if not dis(blob.base + off + k, w).startswith(".word"):
            ok += 1
    return ok / n if n else 0.0


def main(argv):
    as_json = "--json" in argv
    argv = [a for a in argv if a != "--json"]
    if len(argv) != 2:
        print(__doc__)
        return 1
    path, base = argv[0], int(argv[1], 16)
    blob = Blob(path, base)
    n = len(blob)

    pages = []
    for off in range(0, n - 4, PAGE):
        pages.append((off, page_ratio(blob, off, min(PAGE, n - off))))

    runs = []
    start = None
    for off, r in pages:
        if r >= CODE_MIN:
            if start is None:
                start = off
        else:
            if start is not None:
                runs.append((start, off))
                start = None
    if start is not None:
        runs.append((start, n))
    big = [(s, e) for s, e in runs if e - s >= RUN_MIN]
    big = sorted(big, key=lambda x: -(x[1] - x[0]))

    counts = {"stp": 0, "ldp": 0, "ldr": 0, "str": 0, "bl": 0, "b": 0,
              "prologue": 0, "undecoded": 0}
    for off in range(0, n - 4, 4):
        a = base + off
        w = struct.unpack_from("<I", blob.data, off)[0]
        d = dis(a, w)
        if d.startswith(".word"):
            counts["undecoded"] += 1
            continue
        for k in ("stp", "ldp", "ldr", "str", "bl", "b "):
            if d.startswith(k):
                counts[k.strip()] += 1
                break
        if is_prologue(w):
            counts["prologue"] += 1

    result = {
        "file": path,
        "size": n,
        "base": hex(base),
        "pages": len(pages),
        "avg_decode_ratio": round(sum(r for _, r in pages) / max(1, len(pages)), 4),
        "code_runs_ge_64k": [{"start_off": hex(s), "end_off": hex(e),
                              "kb": (e - s) // 1024} for s, e in big[:12]],
        "largest_run_decode_ratio": None,
        "counts": counts,
    }
    if big:
        s, e = big[0]
        ok = sum(1 for off in range(s, e, 4)
                 if not dis(base + off, struct.unpack_from("<I", blob.data, off)[0]).startswith(".word"))
        result["largest_run_decode_ratio"] = round(ok / ((e - s) // 4), 4)

    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("文件 %s  大小 %d B  基址 0x%x  页数 %d" % (path, n, base, len(pages)))
        print("全镜像平均解码率 %.1f%%（数据区会把它压得很低，别拿它判断代码区）"
              % (100 * result["avg_decode_ratio"]))
        print("最大连续代码区：%s" % (result["largest_run_decode_ratio"] and
              "解码率 %.1f%%" % (100 * result["largest_run_decode_ratio"]) or "无"))
        for r in result["code_runs_ge_64k"]:
            print("  %s - %s  (%d KB)" % (r["start_off"], r["end_off"], r["kb"]))
        print("指令计数：%s" % counts)
        print("函数起点（帧指针/栈指针前推）%d 个" % counts["prologue"])
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main(sys.argv[1:]))
