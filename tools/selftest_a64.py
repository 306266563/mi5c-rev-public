# -*- coding: utf-8 -*-
"""a64lib 回归自测：用已知正确的 AArch64 编码做黄金样本。

判据：每条编码必须解出预期助记符（前缀匹配），否则报错退出码 1。
这个脚本的作用是把「改了某族会不会把别人弄坏」变成一条命令能回答的问题。

样本来源：Android 内核 vmlinux 里实际出现过的编码（stp/ldp 帧、adrp+add 取串、
mrs 读 SCTLR_EL1 等），助记符由人工按 ARM ARM 核对，不依赖 capstone。
"""
import sys, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from a64lib import dis

BASE = 0x80008000

# (编码, 期望助记符, 说明)
CASES = [
    (0xd503201f, "nop",         "nop"),
    (0xd65f03c0, "ret",         "函数返回"),
    (0xa9bf7bfd, "stp",         "stp x29,x30,[sp,#-16]! 帧建立"),
    (0xa9407bfd, "ldp",         "ldp x29,x30,[sp] 帧边界"),
    (0xa8c07bfd, "ldp",         "ldp x29,x30,[sp],#16 函数尾声(后变址)"),
    (0xa9bd7bfd, "stp",         "stp x29,x30,[sp,#-48]!"),
    (0x910003fd, "add",         "add x29,sp,#0 帧指针"),
    (0xd10043ff, "sub",         "sub sp,sp,#16"),
    (0xf94003a0, "ldr",         "ldr x0,[x29] 无偏移"),
    (0xf90003a0, "str",         "str x0,[x29]"),
    (0xf9402bfd, "ldr",         "ldr x29,[sp,#80] 正偏移"),
    (0xf81f8e5c, "str",         "str x28,[x18,#-8]! 前变址"),
    (0xb9800a62, "ldrsw",       "ldrsw x2,[x19,#8]"),
    (0x39810800, "ldrb",        "ldrb w0,[x0,#66]"),
    (0xf8605820, "ldr",         "ldr x0,[x1,x0,lsl #3] 寄存器偏移"),
    (0x90000061, "adrp",        "adrp x1,页基址"),
    (0x10000061, "adr",         "adr x1,当前页内"),
    (0xd2800000, "movz",        "movz x0,#0"),
    (0xd50342ff, "msr",         "msr daifset,#0xf"),
    (0xd5384100, "mrs",         "mrs x0,SCTLR_EL1"),
    (0x94000000, "bl",          "bl +0"),
    (0x14000000, "b",           "b +0"),
    (0xd61f0000, "br",          "br x0"),
    (0x9a800400, "csinc",       "csinc 条件选择"),
    (0x93407c00, "sxtw",        "sxtw x0,w0 符号扩展"),
]


def main():
    bad = 0
    for enc, want, note in CASES:
        got = dis(BASE, enc)
        ok = got.startswith(want)
        if not ok:
            bad += 1
        print("%s 0x%08x  %-8s %-34s %s" % ("OK  " if ok else "FAIL", enc, want, got, note))
    print()
    print("%d/%d 通过" % (len(CASES) - bad, len(CASES)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())