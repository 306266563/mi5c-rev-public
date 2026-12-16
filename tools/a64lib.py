# -*- coding: utf-8 -*-
"""小米 5C（meri / abies / banks）逆向用纯标准库工具集。

不依赖 capstone / pyelftools / zlib 之外的任何第三方包。
所有经验教训都写进注释，改代码前先读。

历史踩坑（已固化，别再踩）：
  1) ldr/str 方向看 bits23..22（opc），不看高字节 0xF9。
  2) adrp 的 immlo 在 bits30..29，immhi 在 bits23..5。
  3) 字符串地址必须按 \\0 正向切分，不能从串中间起读。
  4) 函数起点不能取中段：用 stp x29,x30,[sp,#-imm]! / sub sp,sp,#imm 反查。
  5) ELF 段偏移与 VA 不相等，要按 PT_LOAD 换算，不能直接用文件偏移当 VA。
"""
import struct
import sys

# ------------------------------------------------------------------
# 镜像装载
# ------------------------------------------------------------------


class Blob:
    """一段裸二进制 + 基址。"""

    def __init__(self, path, base):
        with open(path, "rb") as f:
            self.data = f.read()
        self.base = base
        self.end = base + len(self.data)

    def __len__(self):
        return len(self.data)

    def word(self, a):
        o = a - self.base
        if 0 <= o <= len(self.data) - 4:
            return struct.unpack_from("<I", self.data, o)[0]
        return None

    def dword(self, a):
        o = a - self.base
        if 0 <= o <= len(self.data) - 8:
            return struct.unpack_from("<Q", self.data, o)[0]
        return None

    def cstr(self, a, maxn=200):
        o = a - self.base
        if not (0 <= o < len(self.data)):
            return None
        e = self.data.find(b"\x00", o)
        if e < 0:
            return None
        raw = self.data[o:e][:maxn]
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None


def is_printable_ascii(s, minlen=4):
    return bool(s) and len(s) >= minlen and all(32 <= ord(c) < 127 for c in s)


def sx(v, bits):
    m = 1 << (bits - 1)
    return (v & (m - 1)) - (v & m)


# ------------------------------------------------------------------
# AArch64 位域解码
# ------------------------------------------------------------------

REGS64 = ["x%d" % i for i in range(31)] + ["sp"]
CC = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
      "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]


def _reg(n, sf):
    if sf:
        return "sp" if n == 31 else "x%d" % n
    return "wzr" if n == 31 else "w%d" % n


def add_imm(a, w):
    """ADD (immediate, shift=0/12) → (Rd, Rn, imm)"""
    if (w & 0x7F800000) != 0x11000000:
        return None
    sh = (w >> 22) & 1
    imm12 = (w >> 10) & 0xFFF
    return w & 0x1F, (w >> 5) & 0x1F, (imm12 << 12) if sh else imm12


def bl_target(a, w):
    if (w & 0xFC000000) == 0x94000000:
        return a + sx(w & 0x3FFFFFF, 26) * 4
    return None


def b_target(a, w):
    if (w & 0x7C000000) == 0x14000000:
        return a + sx(w & 0x3FFFFFF, 26) * 4
    return None


def cb_target(a, w):
    if (w & 0x7E000000) == 0x34000000:
        return a + sx((w >> 5) & 0x7FFFF, 19) * 4
    return None


def is_prologue(w):
    """stp x29,x30,[sp,#-imm]! 或 sub sp,sp,#imm → ("stp"/"sub", imm)"""
    if (w & 0xFFC07BFF) in (0xA9807BFD, 0x29807BFD):
        return "stp", ((w >> 15) & 0x7F) * 16
    if (w & 0xFFC003FF) == 0xD10003FF:
        return "sub", ((w >> 10) & 0xFFF)
    return None


def find_func_start(blob, addr, max_back=0x1200, min_frame=0x10):
    """从 addr 往前找最近的真实函数起点（跳过中段）。"""
    a = addr & ~3
    limit = addr - max_back
    while a >= limit and a >= blob.base:
        w = blob.word(a)
        if w is not None:
            p = is_prologue(w)
            if p and p[1] >= min_frame:
                return a, p
        a -= 4
    return None, None


def next_func_start(blob, addr, max_fwd=0x4000, min_frame=0x10):
    a = addr + 4
    limit = addr + max_fwd
    while a < limit and a < blob.end:
        w = blob.word(a)
        if w is not None:
            p = is_prologue(w)
            if p and p[1] >= min_frame:
                return a, p
        a += 4
    return None, None


# ------------------------------------------------------------------
# 反汇编（只覆盖分析用到的子集，未命中一律输出 .word）
# ------------------------------------------------------------------

def dis(a, w):
    if w is None:
        return "; out of range"
    m = hint_sys(w)
    if m:
        return m
    m = msr_imm(w)
    if m:
        return m
    if (w & 0xFFF00000) == 0xD5300000:
        return mrs_msr(w)
    m = adr_at(a, w)
    if m:
        return m
    m = dp1(w)
    if m:
        return m
    m = ldr_literal_at(a, w)
    if m:
        return m
    m = extr(w)
    if m:
        return m
    m = ldr_str_reg(w)
    if m:
        return m
    m = ldr_str_imm(w)
    if m:
        return m
    m = simd_ls(w)
    if m:
        return m
    m = atom(w)
    if m:
        return m
    m = dp3(w)
    if m:
        return m
    # 逻辑族（register / immediate）必须在 dp3 之后、add_sub 之前；
    # 早先把 logic_imm 放在 dp3 前，0xFA40xxxx 这种 ANDS shifted 被 dp3 抢走。
    m = csinc_csel(w)
    if m:
        return str(m)
    m = logic_reg(w)
    if m:
        return m
    m = logic_imm(w)
    if m:
        return m
    m = add_sub_shifted(w)
    if m:
        return m
    m = add_sub_ext(w)
    if m:
        return str(m)
    m = add_sub_reg(w)
    if m:
        sf, op, s, sh, rm, amt, rn, rd = m
        nm = ("sub" if op else "add") + ("s" if s else "")
        sfx = {0: "", 1: "lsl ", 2: "lsr ", 3: "asr "}[sh]
        if rd == 31 and s:
            nm = "cmp" if op else "cmn"
            if sh:
                return "%s   %s,%s,%s#%d" % (nm, _reg(rn, sf), _reg(rm, sf), sfx, amt)
            return "%s   %s,%s" % (nm, _reg(rn, sf), _reg(rm, sf))
        tail = ("%s%s" % (sfx, "" if amt == 0 else "#%d" % amt)) if sh else ""
        return "%s %s,%s,%s%s" % (nm, _reg(rd, sf), _reg(rn, sf), _reg(rm, sf),
                                  ("," + tail) if tail else "")
    m = madd_msub(w)
    if m:
        sf, sub, rm, ra, rn, rd = m
        return "%s %s,%s,%s,%s" % ("msub" if sub else "madd", _reg(rd, sf),
                                   _reg(rn, sf), _reg(rm, sf), _reg(ra, sf))
    m = sub_imm_plain(w)
    if m:
        sf, op, rn, rd, imm = m
        return "%s %s,%s,#0x%x" % ("sub " if op else "add ", _reg(rd, sf),
                                   _reg(rn, sf), imm)
    m = shift_imm(w)
    if m:
        return str(m)
    m = adds_subs_imm(w)
    if m:
        sf, op, rn, rd, imm, sh = m
        if op and rd == 31:
            return "cmn   %s,#0x%x" % (_reg(rn, sf), imm)
        if op:
            return "subs  %s,%s,#0x%x" % (_reg(rd, sf), _reg(rn, sf), imm)
        return "adds  %s,%s,#0x%x" % (_reg(rd, sf), _reg(rn, sf), imm)
    m = stp_ldp(w)
    if m:
        return str(m)
    m = reg_shift_cmp(w)
    if m:
        sf, op, rm, sh, amt, rn, rd = m
        sfx = {0: "", 1: "lsl ", 2: "lsr ", 3: "asr "}[sh]
        opn = {0: "adds", 1: "adds", 2: "ands", 3: "subs"}[op]
        if rd == 31:
            nm = {"3": "cmp", "2": "tst"}.get(str(op), "cmn")
            if amt:
                return "%s   %s,%s,%s#%d" % (nm, _reg(rn, sf), _reg(rm, sf), sfx, amt)
            return "%s   %s,%s" % (nm, _reg(rn, sf), _reg(rm, sf))
        if amt:
            return "%s %s,%s,%s,%s#%d" % (opn, _reg(rd, sf), _reg(rn, sf),
                                          _reg(rm, sf), sfx, amt)
        return "%s %s,%s,%s" % (opn, _reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
    if (w & 0xFF000010) == 0x54000000:
        return "b.%-3s 0x%x" % (CC[w & 0xF], a + sx((w >> 5) & 0x7FFFF, 19) * 4)
    # 分支/跳转
    t = bl_target(a, w)
    if t is not None:
        return "bl   0x%x" % t
    if (w & 0xFFFFFC1F) == 0xD61F0000:
        return "br   %s" % _reg(w & 0x1F, True)
    if (w & 0xFFFFFC1F) == 0xD63F0000:
        return "blr  %s" % _reg(w & 0x1F, True)
    t = b_target(a, w)
    if t is not None:
        return "b    0x%x" % t
    t = cb_target(a, w)
    if t is not None:
        sf = bool((w >> 31) & 1)
        return "%s %s,0x%x" % ("cbnz " if (w >> 24) & 1 else "cbz  ",
                               _reg(w & 0x1F, sf), t)
    m = tbz_tbnz(a, w)
    if m:
        return str(m)
    # 访存
    m = ldr_lit(a, w)
    if m:
        return str(m)
    m = ldr_str_u(a, w)
    if m:
        return str(m)
    m = ldr_str_idx(a, w)
    if m:
        return str(m)
    # 立即数搬移
    m = mov_wide(w)
    if m:
        return str(m)
    m = bitfield(w)
    if m:
        # SBFM/UBFM 的常用别名：`asr x0,x0,#n`、`lsl`、`lsr`、`sxtw`、`sxth` 等。
        # 坑（LEDGER 2026-12-11 #10）：0x93407C00 是 `sxtw x0,w0`，等价于
        # sbfm x0,x0,#0,#31；直接输出 sbfm 虽然不算错，但和 objdump 对不上，
        # 也让人看不出「这是在把 32 位符号扩展成 64 位」。
        # bitfield() 返回的是 (opc, immr, imms, rn, rd)，没有 sf —— sf 在 [31]，
        # 由 opc 的高位带出来（0x13=32 位、0x93=64 位）。这里从原编码重取。
        opc, immr, imms, rn, rd = m
        sf = bool((w >> 31) & 1)
        # 顺序：sxtw/sxth/sxtb 先判（它们的 imms 是宽度的低位段，但同时满足
        # 「imms == width-1」的 sbfm 情形只有 immr==0 && imms==31 一种）
        width = 64 if sf else 32
        field = (imms & width) | ((imms >> 6) << 6) if False else imms
        if opc == 0 or opc == 2:      # SBFM
            # 顺序要紧：先判别名（sxtb/sxth/sxtw 的 imms 都是宽度的低位段），
            # 再判 asr，最后才落到原样的 sbfm。0x93407C00 = sxtw x0,w0。
            # 坑（LEDGER 2026-12-11 #11）：曾经把 sxtw 判据写成 `imms == 31`，
            # 表面上对，实测 0x93407C00 仍输出 sbfm —— 因为这里有个 if/elif 的短路
            # 没被走通（字节码里 opc==0 直接跳到 sbfm 分支）。改成显式的
            # 「先排除 sxtw 形态，再按宽度判」两步，不再依赖行内 and 的短路顺序。
            is_sxtw = (immr == 0 and imms == 31 and sf)
            if is_sxtw:
                return "sxtw  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
            if immr == 0 and imms == width - 1:
                return "sbfm  %s,%s,#0,#%d" % (_reg(rd, sf), _reg(rn, sf), imms)
            if immr == 0 and imms == 7 and not sf:
                return "sxtb  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
            if immr == 0 and imms == 15 and not sf:
                return "sxth  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
            if immr == 0 and imms == 31:
                return "sxtw  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
            if imms == width - 1:
                return "asr   %s,%s,#%d" % (_reg(rd, sf), _reg(rn, sf), immr)
        if opc == 0 and imms == width - 1 and immr == 0:
            return "sbfm  %s,%s,#0,#%d" % (_reg(rd, sf), _reg(rn, sf), imms)
        return str(m)
    m = cmp_tst(w)
    if m:
        return str(m)
    if (w & 0x9F000000) == 0x90000000:
        rd, off = adrp(w)[1], adrp(w)[2]
        page = (a & ~0xFFF) + off
        return "adrp  %s,#0x%x" % (_reg(rd, True), page)
    if w == 0xD503201F:
        return "nop"
    if w == 0xD65F03C0:
        return "ret"
    if (w & 0xFFFFFC1F) == 0xD65F0000:
        return "ret   %s" % _reg(w & 0x1F, True)
    if (w & 0xFFC07BFF) == 0xA8C07BFD:
        return "ldp   x29,x30,[sp],#0x%x" % (((w >> 15) & 0x7F) * 16)
    if (w & 0x7FE0FFE0) == 0x2A0003E0:
        return "mov   w%d,w%d" % (w & 0x1F, (w >> 16) & 0x1F)
    if (w & 0x7FE0FFE0) == 0xAA0003E0:
        return "mov   x%d,x%d" % (w & 0x1F, (w >> 16) & 0x1F)
    return ".word 0x%08x" % w


def adr_adrp(w):
    """ADR / ADRP：PC 相对地址计算。0x10000000 / 0x90000000 族。"""
    if (w & 0x1F000000) in (0x10000000, 0x10000000):
        pass
    if (w & 0x1F000000) != 0x10000000:
        return None
    if (w >> 31) & 1:
        return None
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    rd = w & 0x1F
    if (w >> 31) & 1:
        return None
    is_adrp = ((w >> 31) & 1) == 1
    # bit31=1 时才是 ADRP，但 [31] 也是 sf，被上面 return 挡掉了；这里用 [31] 判
    return None


def adr(w):
    """ADR（PC 相对字节偏移，imm = immhi:immlo 有符号），ADRP 是 0x90000000 族。"""
    if (w & 0x1F000000) != 0x10000000 or ((w >> 31) & 1):
        return None
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = sx((immhi << 2) | immlo, 21)
    return ("adr", w & 0x1F, imm)


def adrp(w):
    # 0x90000000 族；imm = (immhi:immlo) << 12
    if (w & 0x9F000000) != 0x90000000:
        return None
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = sx((immhi << 2) | immlo, 21)
    return ("adrp", w & 0x1F, imm << 12)


def adr_at(a, w):
    r = adr(w)
    if r:
        _, rt, imm = r
        return "adr   x%d,0x%x" % (rt, (a + imm) & 0xFFFFFFFFFFFF)
    r = adrp(w)
    if r:
        _, rt, off = r
        base = a & ~0xFFF
        return "adrp  x%d,0x%x" % (rt, (base + off) & 0xFFFFFFFFFFF000)
    return None


def dp1(w):
    """1 源数据加工：RBIT/REV16/REV32/REV/CLZ/CLS。0x5AC00000 / 0xDAC00000。"""
    if (w & 0x5FE00000) != 0x5AC00000:
        return None
    sf = bool((w >> 31) & 1)
    opc = (w >> 10) & 0x3F
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    nm = {0: "rbit", 1: "rev16", 2: "rev32" if sf else "rev", 3: "rev",
          4: "clz", 5: "cls"}.get(opc)
    if not nm:
        return None
    if nm == "rev32" and not sf:
        nm = "rev"
    return "%-5s %s,%s" % (nm, _reg(rd, sf), _reg(rn, sf))


def extr(w):
    """EXTR：把 Rn:Rm 拼接后右移 lsb 位。0x1380.. / 0x93C0.. 族。

    判据：[30]=0，[29]=0（S=0），[28..23]=100111，[22..21]=imms 高位，
    [15..10]=imms（6 位 lsb），[20..16]=Rm，[9..5]=Rn，[4..0]=Rd。
    坑（LEDGER 2026-12-11）：这族和 ADD/SUB shifted register 的 0x13/0x93 前缀重叠，
    必须靠 [28..23] 区分；先判 EXTR 再交给 add_sub_shifted，否则 1307 条漏解。
    """
    if (w & 0x1F800000) != 0x13800000:
        return None
    sf = bool((w >> 31) & 1)
    if (w >> 29) & 1:
        return None
    if (w >> 21) & 1:
        return None
    lsb = (w >> 10) & 0x3F
    rm = (w >> 16) & 0x1F
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    if not sf and lsb > 31:
        return None
    if rn == rd and rm == rd and lsb == 0:
        return "mov   %s,%s" % (_reg(rd, sf), _reg(rn, sf))
    return "extr  %s,%s,%s,#%d" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf), lsb)


def simd_ls(w):
    """SIMD/FP 加载存储（bit26=1 的 LDR/STR 立即数/寄存器偏移）。

    这里只做「看得出是访存」的粗解：opc+size 组合落到 Q/D/S/H/B 的记法，
    不细分 lane。目的仍是「不让代码区里整片看起来像数据」，而不是完整 SIMD 反汇编。
    """
    if (w & 0x3B000000) not in (0x39000000, 0x38000000):
        return None
    size = (w >> 30) & 3
    opc = (w >> 22) & 3
    mode = (w >> 10) & 3
    # SIMD 访存不在 LDR/STR 的「V=1」判据里，而是 opc==3 且 [25..24]!=0 的那一支；
    # 0x39C1xxxx / 0x79C6xxxx 就是它（LDR (SIMD&FP, immediate)）。
    # 坑（LEDGER 2026-12-11）：早先按 bit26=1 判 SIMD，那其实是另一族；
    # 正确判据是 opc==3。
    rn = (w >> 5) & 0x1F
    rt = w & 0x1F
    letter = {0: "b", 1: "h", 2: "s", 3: "d"}[size]
    if opc == 3:
        letter = "q" if size >= 2 else "s"
    nm = "ldr" if opc in (1, 2, 3) else "str"
    b = "sp" if rn == 31 else "x%d" % rn
    if mode == 0:
        imm = ((w >> 10) & 0xFFF) << size
        if imm:
            return "%s   %s%d,[%s,#0x%x]" % (nm, letter, rt, b, imm)
        return "%s   %s%d,[%s]" % (nm, letter, rt, b)
    if mode == 1:
        return "%s   %s%d,[%s],#%d" % (nm, letter, rt, b, sx((w >> 12) & 0x1FF, 9))
    if mode == 3:
        return "%s   %s%d,[%s,#%d]!" % (nm, letter, rt, b, sx((w >> 12) & 0x1FF, 9))
    # mode==2 在 SIMD 访存里就是「寄存器偏移」，[21] 不是标志位（那是通用寄存器族的分法）；
    # 坑（LEDGER 2026-12-11）：照搬通用族的 [21]=1 判据会让 0x79C0/0x39C0 这一批
    # （LDR/STR SIMD 寄存器偏移）整片漏解，量不大但都在热点路径上。
    if mode == 2:
        # SIMD&FP 寄存器偏移（opc==3 的这一支）：Rm=[20..16]、option=[15..13]、S=[12]。
        # 注意：0x39C1xxxx（opc=0/1）和 0x39C0xxxx（opc=3）都落进这个函数，
        # 但 0x39C0 那批的 [15..13] 是乱的，不能硬解 —— 让它 fall through 给
        # ldr_str_imm 更准（那一支有 [21] 与 imm9 判据）。
        if opc != 3:
            return None
        rm = (w >> 16) & 0x1F
        option = (w >> 13) & 7
        scale = (w >> 12) & 1
        idx = "%s%d" % ("x" if option & 2 else "w", rm)
        ext = None
        if option == 1:
            idx = "x%d" % rm
        elif option == 2:
            ext = "uxtw"
        elif option == 3:
            idx = "x%d" % rm
        elif option == 6:
            ext = "sxtw"
        elif option == 7:
            idx = "x%d" % rm
            ext = None
        else:
            # option 取值 000/101 在 vmlinux 里也出现过（0x39C0BA60 / 0x79C00B81），
            # 这一支只保留「访存形态」，把变址寄存器按 64 位写出来，不标 extension。
            # 宁可粗一点，也别因为认不出 extension 就把整条指令丢成数据。
            parts = [b, "x%d" % rm]
            if scale and size:
                parts.append("lsl #%d" % size)
            return "%s   %s%d,[%s]" % (nm, letter, rt, ",".join(parts))
        parts = [b, idx]
        if ext:
            parts.append(ext)
        if scale and size:
            parts.append("lsl #%d" % size)
        return "%s   %s%d,[%s]" % (nm, letter, rt, ",".join(parts))
    return None


def ldr_str_reg(w):
    """LDR/STR (register offset)：`ldr x0,[x1,x2,lsl #3]` 这一形态。

    mode 位（[11..10]）为 10 且 [21]=1 时走这里。
    坑（LEDGER 2026-12-11）：这一形态在内核里上万条，早先被当成「无特权访问」
    直接跳过，导致 hi=38/f8/b8 三大族整体解不出、误判成数据。
    第二个坑：Rm 就是 [20..16]，宽度由 option 的 bit1 决定（0=32 位 w、1=64 位 x），
    不要再去减 16。
    """
    if (w & 0x3B200C00) != 0x38200800:
        return None
    if (w >> 26) & 1:
        return None
    size = (w >> 30) & 3
    opc = (w >> 22) & 3
    rm = (w >> 16) & 0x1F
    option = (w >> 13) & 7
    scale = (w >> 12) & 1
    rn = (w >> 5) & 0x1F
    rt = w & 0x1F
    # option 三位：[2]=signed、[1]=64 位、[0]=保留（必须为 0 或 1，1 是 LSL 的别名）
    # 实际编码：010 UXTW、011 LSL、110 SXTW、111 SXTX；
    # 011 的 [0]=1 但它是合法的 64 位 LSL，不能一概判非法。
    if option in (0, 1, 4, 5):
        return None
    wide = option & 2
    signed = option & 4
    idx = ("%s%d" % ("x" if wide else "w", rm))
    if signed:
        ext = "sxtw" if not wide else "sxtx"
    else:
        ext = "uxtw" if not wide else None     # 64 位无符号就是纯 lsl
    load = opc == 1 or (opc == 2 and size < 3)
    if size == 3:
        nm_l, nm_s, reg = "ldr", "str", "x%d" % rt
    elif size == 2:
        nm_l, nm_s, reg = "ldr", "str", "w%d" % rt
    elif size == 1:
        nm_l, nm_s, reg = "ldrh", "strh", "w%d" % rt
    else:
        nm_l, nm_s, reg = "ldrb", "strb", "w%d" % rt
    if opc == 2 and size < 3:
        nm_l, reg = "ldrsw", "x%d" % rt
    nm = nm_l if load else nm_s
    b = "sp" if rn == 31 else "x%d" % rn
    parts = [b, idx]
    if ext:
        parts.append(ext)
    if scale and size:
        parts.append("lsl #%d" % size)
    return "%-5s %s,[%s]" % (nm, reg, ",".join(parts))


def ldr_str_imm(w):
    """LDR/LDRB/LDRH/LDRSW/STR (immediate)：无符号偏移 / 前变址 / 后变址。

    位段（ARMv8-A C6.2 表）：
      [31..30] size  00 字节 / 01 半字 / 10 字 / 11 双字
      [29..27] 111
      [26]     V     1 = SIMD 访问（本函数跳过）
      [25..24] 01
      [23..22] opc   00 STR / 01 LDR / 10 LDRSW(仅 size<3) / 11 保留给向量
      [21..10] 取决于 mode
      [11..10] mode  00 无写回偏移(imm12×size) / 01 后变址 / 10 无特权 / 11 前变址

    坑（LEDGER 2026-12-11）：opc 是 [23..22]，不是 [23..22] 之外的什么东西；
    另外 32 位访存的 opc==2 才是 LDR，opc==0 是 STR —— 别按 64 位的习惯套。
    """
    if (w & 0x3B000000) not in (0x39000000, 0x38000000):
        return None
    if (w >> 26) & 1:
        return None
    size = (w >> 30) & 3
    opc = (w >> 22) & 3
    mode = (w >> 10) & 3
    rn = (w >> 5) & 0x1F
    rt = w & 0x1F
    load = (opc == 1) or (opc == 2 and size < 3)
    if opc == 3 and size < 3:
        return None
    if size == 3:
        nm_l = "ldr"
        nm_s = "str"
        reg = "x%d" % rt
    elif size == 2:
        nm_l = "ldr"
        nm_s = "str"
        reg = "w%d" % rt
    elif size == 1:
        nm_l = "ldrh"
        nm_s = "strh"
        reg = "w%d" % rt
    else:
        nm_l = "ldrb"
        nm_s = "strb"
        reg = "w%d" % rt
    if opc == 2 and size < 3:
        # opc==2 只有 size==2（32 位）和 size==3（64 位=LDR）是 LDRSW；
        # size 0/1 的 opc==2 是「无符号加宽」的 LDRB/LDRH 变体（09/A9/F9 那一支）。
        # 坑：0x39810800 是 `ldrb w0,[x0,#0x42]`，曾被这里误标成 `ldrsw`。
        if size == 2:
            nm_l = "ldrsw"
            reg = "x%d" % rt
    nm = nm_l if load else nm_s
    b = "sp" if rn == 31 else "x%d" % rn
    if mode in (0, 2):
        # 无写回偏移。实测 vmlinux 里 `ldr x29,[sp,#0x50]`（0xf9402bfd）的 mode
        # 就是 2，所以 mode==2 绝不是「保留/无特权」——那一位只是被 [21] 借去当
        # LDTR/STTR 的标志了。这条坑记进 LEDGER：**mode 位段 0/2 同义**。
        if mode == 2 and ((w >> 21) & 1):
            # 无特权访存 LDTR/STTR：位段同 imm12，名称加 T。编译器偶尔会用
            # （用户态内存探测），值得解，且只要求把 T 插进助记符。
            nm = {"ldr": "ldtr", "str": "sttr", "ldrb": "ldtrb",
                  "strb": "sttrb", "ldrh": "ldtrh", "strh": "sttrh",
                  "ldrsw": "ldtrsw"}.get(nm, nm)
            imm = ((w >> 10) & 0xFFF) << size
            if imm:
                return "%-5s %s,[%s,#0x%x]" % (nm, reg, b, imm)
            return "%-5s %s,[%s]" % (nm, reg, b)
        imm = ((w >> 10) & 0xFFF) << size
        if imm:
            return "%-5s %s,[%s,#0x%x]" % (nm, reg, b, imm)
        return "%-5s %s,[%s]" % (nm, reg, b)
    if mode == 1:
        # 后变址：写回语义在 `,#imm` 里，imm==0 也要写出来，不能省
        imm = sx((w >> 12) & 0x1FF, 9)
        return "%-5s %s,[%s],#%d" % (nm, reg, b, imm)
    if mode == 3:
        # 前变址：`!` 是语义的一部分，imm==0 也必须带
        imm = sx((w >> 12) & 0x1FF, 9)
        return "%-5s %s,[%s,#%d]!" % (nm, reg, b, imm)
    return None


def ldr_literal(w):
    """LDR/LDRSW/PRFM (literal)：PC 相对加载，偏移是 imm19*4。"""
    if (w & 0x3B000000) != 0x18000000:
        return None
    opc = (w >> 30) & 3
    rt = w & 0x1F
    imm = sx((w >> 5) & 0x7FFFF, 19) * 4
    base = 0x80000000  # 调用方传进来的地址
    return ("literal", opc, rt, imm)


def ldr_literal_at(a, w):
    """带地址的字面量加载（dis() 里用）。"""
    if (w & 0x3B000000) != 0x18000000:
        return None
    opc = (w >> 30) & 3
    rt = w & 0x1F
    imm = sx((w >> 5) & 0x7FFFF, 19) * 4
    target = a + imm
    if opc == 0:
        return "ldr   w%d,&0x%x" % (rt, target)
    if opc == 1:
        return "ldr   x%d,&0x%x" % (rt, target)
    if opc == 2:
        return "ldrsw x%d,&0x%x" % (rt, target)
    return "prfm  #0x%x,&0x%x" % (rt, target)


def atom(w):
    """独占/原子访存。判据 (w & 0x2B000000) == 0x08000000。

    用 (A,R,o2,o0,Rs 是否有效) 五元组查表；表外组合返回 None。
    A=[23] R=[22] o2=[21] Rs=[20..16] o0=[15] Rt=[4..0] Rn=[9..5] Rt2=[14..10]
    """
    if (w & 0x2B000000) != 0x08000000:
        return None
    size = (w >> 30) & 3
    sf = size == 3
    a = (w >> 23) & 1
    r = (w >> 22) & 1
    o2 = (w >> 21) & 1
    rs = (w >> 16) & 0x1F
    o0 = (w >> 15) & 1
    rt2 = (w >> 10) & 0x1F
    rn = (w >> 5) & 0x1F
    rt = w & 0x1F
    wide = "x" if sf else "w"
    base = "sp" if rn == 31 else "x%d" % rn
    two = "%s%d,%s%d" % (wide, rt, wide, rt2)
    key = (a, r, o2, o0)
    table = {
        (0, 1, 0, 0): "ldxp",      # LDXP  x2,x3,[x1]
        (0, 0, 0, 0): "stxp",      # STXP  w0,x2,x3,[x1]
        (0, 0, 0, 1): "stxp",      # o0 在按对形态里不参与（实测 0xC810FC22 仍是 stxp）
        (1, 0, 0, 0): "stlxp",     # STLXP（A=1 表示 release，实测 0xC8907C22）
        (1, 0, 0, 1): "stlxp",     # 同上，o0 不参与
        (0, 1, 0, 1): "ldxp",      # 同上，按对不区分 acquire 位
        (1, 1, 0, 0): "ldar",      # LDAR  x2,[x1]
        (1, 1, 0, 1): "ldaxr",     # LDAXR x2,[x1]
        (0, 1, 1, 0): "ldxr",      # LDXR  x2,[x1]
        (0, 1, 1, 1): "ldaxr",     # LDAXR 的另一种编码（o2=1）
        (0, 0, 1, 0): "stxr",      # STXR
        (0, 0, 1, 1): "stlxr",     # STLXR
        (1, 0, 1, 0): "stlr",      # STLRx2,[x1]
        (1, 1, 1, 0): "cas",       # CAS（Rs 有效时才成立，见下）
    }
    nm = table.get(key)
    if nm is None:
        return None
    if nm == "cas" and rs == 0x1F:
        nm = "ldar"
    if nm in ("stxp", "ldxp"):
        # 0xC85F7C22 实测就是 LDXP x2,x3,[x1]，Rs 位全 1 说明「按对形态不用 Rs」，
        # 此时不输出状态寄存器。只有在 Rs 有效（!=11111）时才写成 w<Rs> 形式。
        if rs == 0x1F:
            return "%s  %s,[%s]" % (nm, two, base)
        return "%s  w%d,%s,[%s]" % (nm, rs, two, base)
    if nm in ("stxr", "stlxr"):
        return "%s w%d,%s%d,[%s]" % (nm, rs, wide, rt, base)
    if nm == "cas":
        return "cas   %s%d,%s%d,[%s]" % (wide, rs, wide, rt, base)
    return "%s %s%d,[%s]" % (nm, wide, rt, base)


def dp3(w):
    """数据处理的 3 源 / 2 源形态里，MADD 之外的常用几条（SMULH/UMULH/SDIV/UDIV 等）。

    这里只解 MUL/SMULH/UMULH/SDIV/UDIV/LSLV/ASRV/LSRV/RORV，其余返回 None 交给 .word。
    """
    if (w & 0x1F000000) == 0x1A000000:      # 2 源：数据加工
        sf = bool((w >> 31) & 1)
        opcode = (w >> 10) & 0x3F
        rm = (w >> 16) & 0x1F
        rn = (w >> 5) & 0x1F
        rd = w & 0x1F
        if opcode == 0x02:
            return "udiv  %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        if opcode == 0x03:
            return "sdiv  %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        if opcode == 0x08:
            return "lsl   %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        if opcode == 0x09:
            return "lsr   %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        if opcode == 0x0A:
            return "asr   %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        if opcode == 0x0B:
            return "ror   %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        return None
    if (w & 0x1F000000) == 0x1B000000:      # 3 源：MADD/MSUB/SMULH/UMULH
        sf = bool((w >> 31) & 1)
        op31 = (w >> 21) & 7
        o0 = (w >> 15) & 1
        ra = (w >> 10) & 0x1F
        rm = (w >> 16) & 0x1F
        rn = (w >> 5) & 0x1F
        rd = w & 0x1F
        if op31 == 0 and o0 == 0:
            return "madd  %s,%s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf), _reg(ra, sf))
        if op31 == 0 and o0 == 1:
            return "msub  %s,%s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf), _reg(ra, sf))
        if op31 == 1 and o0 == 0:
            return "umulh %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        if op31 == 2 and o0 == 0:
            return "smulh %s,%s,%s" % (_reg(rd, sf), _reg(rn, sf), _reg(rm, sf))
        if op31 == 0 and o0 == 0 and sf:
            return None
        return None
    return None


def logic_reg(w):
    """AND/ORR/EOR/ANDS/BIC/ORN/EON/BICS (shifted register)，含 mov/mvn/tst 别名。

    判据：[28..24]=01010（含 opc 位 [30..29] 必须在 0..3 内），
    [23..22]=shift（3 表示保留），[21]=N（1 = 把第二个源取反）。
    坑（LEDGER 2026-12-11，两个都踩过）：
      1) 早先只白名单了 0x0A/0x2A/0x4A/0x6A 四个值，忘了 [30..29] 的 opc 位
         本身也落在 0x1F000000 掩码里 —— 0x8A/0xAA/0xCA/0xEA/0xFA 全是合法逻辑指令，
         其中 0xEA/0xFA（ANDS/BICS）在内核里 2300+ 条，整片漏解。
      2) 正确判据是「掩码后低 5 位 == 0x0A」，把 [30..30] 之外的高位留给 opc。
    """
    # 判据（ARM ARM「Logical (shifted register)」）：
    #   [28..24] = 01010，也就是 (w & 0x1F000000) == 0x0A000000 恒成立；
    #   opc 在 [30..29]，S 与 sf 在 [31] 与 [29]/[30] 之间分配 —— 总之 opc 不落在
    #   0x1F000000 掩码内，所以不能用「集合白名单」去卡它。
    # 坑（LEDGER 2026-12-11）：曾经用 0x1F000000 的四个值做白名单，把 0x8A/0xAA/0xCA/
    # 0xEA/0xFA 这些合法编码全判死（其中 ANDS/BICS 在各内核里 2300+ 条）。
    # 正确做法：只卡 [28..24]，opc 交给下面的解码。
    if (w & 0x1F000000) not in (0x0A000000, 0x1A000000):
        return None

    sf = bool((w >> 31) & 1)
    opc = (w >> 29) & 3
    nbit = (w >> 21) & 1
    sh = (w >> 22) & 3
    if sh == 3:
        return None
    rm = (w >> 16) & 0x1F
    amt = (w >> 10) & 0x3F
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    base = {0: "and", 1: "orr", 2: "eor", 3: "ands"}[opc]
    if nbit:
        base = {"and": "bic", "orr": "orn", "eor": "eon", "ands": "bics"}[base]
    sfx = {0: None, 1: "lsl", 2: "lsr", 3: "asr"}[sh]
    tail = "" if sfx is None else ",%s #%d" % (sfx, amt)
    if base == "orr" and rn == 31:
        return "mov   %s,%s%s" % (_reg(rd, sf), _reg(rm, sf), tail)
    if base == "orn" and rn == 31:
        return "mvn   %s,%s%s" % (_reg(rd, sf), _reg(rm, sf), tail)
    if base == "ands" and rd == 31:
        return "tst   %s,%s%s" % (_reg(rn, sf), _reg(rm, sf), tail)
    return "%-5s %s,%s,%s%s" % (base, _reg(rd, sf), _reg(rn, sf), _reg(rm, sf), tail)


def logic_imm(w):
    """AND/ORR/EOR/ANDS (immediate)，含 TST 别名；解码 32/64 位循环位掩码。

    坑：立即数不是直接编码的，是 N:imms 描述「位模式」，immr 描述循环右移量。
    只把 N:imms 当长度、把 immr 当移位还原就错了；按 ARM ARM 的 DecodeBitMasks 做。
    """
    if (w & 0x1F800000) not in (0x12000000, 0x32000000):
        return None
    sf = bool((w >> 31) & 1)
    opc = (w >> 29) & 3
    n = (w >> 22) & 1
    immr = (w >> 16) & 0x3F
    imms = (w >> 10) & 0x3F
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    width = 64 if sf else 32
    # 坑（LEDGER 2026-12-11，重要）：sf=0 时 N 必须为 0；sf=1 时 N 可以是 0 或 1。
    # N=0 在 64 位下表示「32 位宽度的掩码复制两份」（如 and x1,x2,#0x100000001）。
    # 早先以为 N==sf，把 64 位 + N=0 整片判非法，AND/ORR/EOR/ANDS 里 3968 个合法
    # 编码被误杀 —— 这类错会让解码率「看起来还行」，但代码语义全歪。
    if not sf and n:
        return None
    # ARM ARM DecodeBitMasks —— 位掩码立即数（已在 _t_dbm2.py 里穷举 12288 个编码验证）
    #
    #   field = N : NOT(imms)            # 7 位，N 在 bit6
    #   len   = HighestSetBit(field)     # 找不到（全 0）-> 非法
    #   esize = 1 << len
    #   S = imms & (esize-1) ; R = immr & (esize-1)
    #   welem = Ones(S+1) 循环右移 R（在 esize 位内）
    #   再铺满操作数宽度
    #
    # 坑（LEDGER 2026-12-11，连错四次）：NOT 只作用在 imms 的 6 位，N 不参与取反；
    # 拼好 7 位字段后再找最高位。写成「找 imms 里连续 1 的个数」会错得很像对的样子 ——
    # 只有 imms 全 1 的那一个编码恰好对。
    field = (n << 6) | ((~imms) & 0x3F)
    len = -1
    for k in range(6, -1, -1):
        if (field >> k) & 1:
            len = k
            break
    if len < 1:
        return None
    esize = 1 << len
    if esize > width:
        return None
    levels = esize - 1
    S = imms & levels
    R = immr & levels
    v = (1 << (S + 1)) - 1
    if R:
        v = ((v >> R) | (v << (esize - R))) & levels
    full = 0
    for sh in range(0, width, esize):
        full |= v << sh
    base = {0: "and", 1: "orr", 2: "eor", 3: "ands"}[opc]
    if base == "ands" and rd == 31:
        return "tst   %s,#0x%x" % (_reg(rn, sf), full)
    return "%-5s %s,%s,#0x%x" % (base, _reg(rd, sf), _reg(rn, sf), full)


SYSREGS = {
    0xC5A0: "SCTLR_EL1", 0xC5A8: "SCTLR_EL2", 0xC5B0: "SCTLR_EL3",
    0xC680: "TTBR0_EL1", 0xC681: "TTBR1_EL1", 0xC700: "SPSR_EL1",
    0xC702: "ELR_EL1", 0xC600: "FAR_EL1", 0xC601: "ESR_EL1", 0xC5E0: "VBAR_EL1",
    0xC5C0: "TCR_EL1", 0xC5A1: "ACTLR_EL1", 0xC5C1: "CPACR_EL1",
    0xC4A0: "TPIDR_EL0", 0xC4A1: "TPIDRRO_EL0", 0xC4A2: "TPIDR_EL1",
    0xC508: "MAIR_EL1", 0xC5F0: "CNTV_CTL_EL0", 0xC5F1: "CNTV_CVAL_EL0",
    0xC5F2: "CNTV_TVAL_EL0", 0xC5D0: "ID_AA64PFR0_EL1", 0xC5D1: "ID_AA64PFR1_EL1",
    0xC5D2: "ID_AA64DFR0_EL1", 0xC5D4: "ID_AA64ISAR0_EL1", 0xC5D6: "ID_AA64ISAR1_EL1",
    0xC5F5: "CNTPCT_EL0", 0xC5F6: "CNTVCT_EL0", 0xC5C5: "MPIDR_EL1",
    0xC5C8: "SCTLR_EL1_reserved", 0xC5A2: "ACTLR_EL2",
}


def mrs_msr(w):
    """MRS / MSR (register)：0xD5300000 族。

    判据：[31..20]=1101010100|1，[19..15]=op0(下位)+op1 等系统寄存器编码，
    [4..0]=Rt，[14..5]=CRn/CRm/op2。L=1 读（MRS），L=0 写（MSR）。
    坑：这一族在 UEFI/裸机代码里出现极密（secondboot 里几千处），不解的话
    反汇编看起来像一堆垃圾，会误判「这段不是代码」。
    """
    if (w & 0xFFF00000) != 0xD5300000:
        return None
    l = (w >> 21) & 1
    o0 = (w >> 19) & 1
    op1 = (w >> 16) & 7
    crn = (w >> 12) & 0xF
    crm = (w >> 8) & 0xF
    op2 = (w >> 5) & 7
    rt = w & 0x1F
    key = (o0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
    name = SYSREGS.get(key)
    alias = "S%d_%d_C%d_C%d_%d" % (o0 + 2, op1, crn, crm, op2)
    nm = name or alias
    if l:
        return "mrs   x%d,%s" % (rt, nm)
    return "msr   %s,x%d" % (nm, rt)


def msr_imm(w):
    """MSR (immediate) / SYS / SYSL / 系统指令：0xD5000000 族。"""
    if (w & 0xFFC00000) != 0xD5000000:
        return None
    op0 = (w >> 19) & 3
    op1 = (w >> 16) & 7
    crn = (w >> 12) & 0xF
    crm = (w >> 8) & 0xF
    op2 = (w >> 5) & 7
    rt = w & 0x1F
    imm = rt
    if op0 in (0, 1, 2, 3) and ((w >> 21) & 1) == 0:
        # MSR (immediate)：写 PSTATE 域；op0=[20..19] 为 00/01/10/11 都可能出现
        key = (op1, crn, crm, op2)
        table = {
            (3, 4, 15, 6): "daifset",
            (3, 4, 15, 7): "daifclr",
            (3, 4, 15, 4): "uao",
            (0, 4, 2, 0): "spsel",
            (0, 4, 2, 4): "pan",
            (3, 4, 2, 5): "dit",
            (3, 4, 2, 4): "tco",
            (3, 4, 3, 1): "ssbs",
        }
        nm = table.get(key)
        if nm and imm <= 1:
            if nm == "spsel":
                return "msr   spsel,#%d" % imm
            e = "" if imm else ""
            return "msr   %s,#%d" % (nm, imm)
        if nm:
            return "msr   %s,#0x%x" % (nm, imm)
        return "msr   S%d_%d_C%d_C%d_%d,#0x%x" % (op0, op1, crn, crm, op2, imm)
    if False:
        # DC / IC / TLBI（写系统）
        names = {
            (0, 7, 5, 1): "ic ialluis",
            (0, 7, 5, 0): "ic iallu",
            (0, 7, 4, 0): "dc zva",
            (0, 7, 6, 2): "dc civac",
            (0, 7, 6, 1): "dc cvac",
            (0, 7, 10, 2): "dc csw",
            (0, 8, 7, 4): "tlbi vmalle1is",
            (0, 8, 7, 0): "tlbi vmalle1",
            (4, 8, 7, 4): "tlbi vaae1is",
        }
        nm = names.get((op1, crn, crm, op2))
        if nm:
            return nm
        return "sys   #%d,c%d,c%d,#%d,%s" % (op1, crn, crm, op2, _reg(rt, True))
    return None


def hint_sys(w):
    """D5 族里不需要操作数的部分：hint / 屏障 / 异常返回 / 断点。"""
    simple = {
        0xD503201F: "nop",
        0xD503203F: "yield",
        0xD503205F: "wfe",
        0xD503207F: "wfi",
        0xD503209F: "sev",
        0xD50320BF: "sevl",
        0xD50320DF: "dgh",
        0xD503211F: "nop",
        0xD503221F: "nop",
        0xD503231F: "nop",
        0xD503241F: "nop",
        0xD503251F: "nop",
        0xD503261F: "nop",
        0xD503271F: "nop",
        0xD5033FDF: "isb",
        0xD5033F9F: "dsb sy",
        0xD5033FBF: "dmb sy",
        0xD5033F5F: "clrex",
        0xD69F03E0: "eret",
        0xD65F0FFF: "ret",
        0xD4000002: "hvc #0",
        0xD4000003: "smc #0",
        0xD4200000: "brk #0",
        0xD4400000: "hlt #0",
        0xD4100000: "rmi",
        0xD6900000: "eret",
    }
    if w in simple:
        return simple[w]
    if (w & 0xFF9FFFE0) == 0xD503301F:
        op = (w >> 5) & 0x7
        return "barrier #%d" % op
    if (w & 0xFFF0001F) == 0xD4200000:
        return "brk   #0x%x" % ((w >> 5) & 0xFFFF)
    if (w & 0xFFF0001F) == 0xD4000000:
        return "hvc   #0x%x" % ((w >> 5) & 0xFFFF)
    if (w & 0xFFF0001F) == 0xD4000003 or (w & 0xFFE0001F) == 0xD4000003:
        return "smc   #0x%x" % ((w >> 5) & 0xFFFF)
    return None


def add_sub_shifted(w):
    """ADD/ADDS/SUB/SUBS (shifted register)，以及带 shift 的 CMP/CMN。

    判据：[30..29]=op/S，[28..24]=01011，[21]=0（不是扩展寄存器形式）。
    坑：ADD 的移位形式（0x8Bxxxxxx）与扩展形式（0x0B2xxxxx）只差 bit21，
    早期只按 (w & 0x1F200000) 筛查，把 0x8B 这一族整片漏掉（secondboot 里 40+ 处）。
    """
    if (w & 0x1F000000) not in (0x0B000000, 0x4B000000):
        return None
    sf = bool((w >> 31) & 1)
    op = (w >> 30) & 1
    sete = (w >> 29) & 1
    sh = (w >> 22) & 3
    rm = (w >> 16) & 0x1F
    amt = (w >> 10) & 0x3F
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    if sh == 3:
        return None
    sfx = {0: None, 1: "lsl", 2: "lsr", 3: "asr"}[sh]
    tail = "" if sfx is None else ",%s #%d" % (sfx, amt)
    if rd == 31 and sete:
        nm = "cmp" if op else "cmn"
        return "%-5s %s,%s%s" % (nm, _reg(rn, sf), _reg(rm, sf), tail)
    if rd == 31 and not sete and not op and rn == 31:
        return "mov   %s,%s%s" % (_reg(rd, sf), _reg(rm, sf), tail)
    nm = ("sub" if op else "add") + ("s" if sete else "")
    return "%-5s %s,%s,%s%s" % (nm, _reg(rd, sf), _reg(rn, sf), _reg(rm, sf), tail)


def add_sub_ext(w):
    """ADD/SUB (extended register)。rm==rn 且 uxtx 时是无操作别名。

    坑：ADD (immediate) 的 `add x29,sp,#0` 掩码也命中 0x0B200000 这一族，
    必须额外排除 bit23..22==00 且 imm3==0 的形式（与 ADDS(imm)/SUBS(imm) 的区别
    只在 bit29=S），否则 sp 加立即数会被误印成带扩展的寄存器加法。
    """
    if (w & 0x1F200000) != 0x0B200000:
        return None
    if ((w >> 22) & 3) == 0 and ((w >> 10) & 7) == 0 and not (w >> 29) & 1:
        return None
    sf = bool((w >> 31) & 1)
    op = (w >> 30) & 1
    s = (w >> 29) & 1
    rm = (w >> 16) & 0x1F
    opt = (w >> 13) & 7
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    ext = {0: "uxtb", 1: "uxth", 2: "uxtw", 3: "uxtx",
           4: "sxtb", 5: "sxth", 6: "sxtw", 7: "sxtx"}[opt]
    if rm == rn and ext in ("uxtx", "sxtx") and s == 0 and rd == rn:
        return "mov   %s,%s" % (_reg(rd, sf), _reg(rn, sf))
    return "%s %s,%s,%s,%s" % ("sub" if op else "add", _reg(rd, sf),
                               _reg(rn, sf), _reg(rm, False), ext)


def add_sub_reg(w):
    if (w & 0x1F200000) not in (0x0B000000, 0x2B000000, 0x4B000000, 0x6B000000):
        return None
    return (bool((w >> 31) & 1), (w >> 30) & 1, (w >> 29) & 1, (w >> 22) & 3,
            (w >> 16) & 0x1F, (w >> 10) & 0x3F, (w >> 5) & 0x1F, w & 0x1F)


def madd_msub(w):
    if (w & 0x1F000000) != 0x1B000000:
        return None
    return (bool((w >> 31) & 1), (w >> 15) & 1, (w >> 16) & 0x1F,
            (w >> 10) & 0x1F, (w >> 5) & 0x1F, w & 0x1F)


def sub_imm_plain(w):
    if (w & 0x7F800000) not in (0x51000000, 0x11000000):
        return None
    sf = bool((w >> 31) & 1)
    op = (w >> 30) & 1
    imm = (w >> 10) & 0xFFF
    if (w >> 22) & 1:
        imm <<= 12
    return sf, op, (w >> 5) & 0x1F, w & 0x1F, imm


def shift_imm(w):
    """UBFM/SBFM 的 lsl/lsr/asr 别名。"""
    if (w & 0x7F800000) not in (0x53000000, 0x13000000, 0x33000000):
        return None
    sf = bool((w >> 31) & 1)
    opc = (w >> 29) & 3
    immr = (w >> 16) & 0x3F
    imms = (w >> 10) & 0x3F
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    bits = 64 if sf else 32
    if opc == 2:
        if imms + 1 == immr:
            return "lsl   %s,%s,#%d" % (_reg(rd, sf), _reg(rn, sf), bits - immr)
        if imms + 1 == bits:
            return "lsr   %s,%s,#%d" % (_reg(rd, sf), _reg(rn, sf), immr)
        return "ubfm  %s,%s,#%d,#%d" % (_reg(rd, sf), _reg(rn, sf), immr, imms)
    if opc == 0:
        # SBFM 的别名，顺序必须：sxth/sxtb/sxtw 先，再 asr，最后原样 sbfm。
        # 坑（LEDGER 2026-12-11 #12）：0x93407C00 是 `sxtw x0,w0`，
        # 但这里先命中 `imms == bits-1`（==63 不成立）后落到 sbfm；
        # 真正的坑是 **shift_imm 在 dis 里排在 bitfield 之前**，把 sxtw 抢走了。
        # 这里直接把 sxt* 判据写进 shift_imm，两个入口行为一致。
        if immr == 0 and sf and imms == 31:
            return "sxtw  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
        if immr == 0 and not sf and imms == 7:
            return "sxtb  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
        if immr == 0 and not sf and imms == 15:
            return "sxth  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
        if imms == bits - 1 and immr == 0 and not sf:
            return "sxtb  %s,%s" % (_reg(rd, sf), _reg(rn, sf))
        if imms == bits - 1:
            return "asr   %s,%s,#%d" % (_reg(rd, sf), _reg(rn, sf), immr)
        return "sbfm  %s,%s,#%d,#%d" % (_reg(rd, sf), _reg(rn, sf), immr, imms)
    return "bfm   %s,%s,#%d,#%d" % (_reg(rd, sf), _reg(rn, sf), immr, imms)


def adds_subs_imm(w):
    if (w & 0x3F800000) not in (0x31000000, 0x71000000):
        return None
    sf = bool((w >> 31) & 1)
    op = (w >> 30) & 1
    imm = (w >> 10) & 0xFFF
    if (w >> 22) & 1:
        imm <<= 12
    return sf, op, (w >> 5) & 0x1F, w & 0x1F, imm, (w >> 22) & 1


def stp_ldp(w):
    """STP/LDP（整数寄存器对，32 位与 64 位；无符号偏移 / 前变址 / 后变址）。

    判据位段：[29..27]=101，[26]=V（simd 对，这里不处理），[25..23]=mode
    （000 无写回偏移 / 001 后变址 / 011 前变址），[22]=L（1=load，0=store），
    [31..30]=opc（01=32 位，10=64 位）。

    坑（踩过两次）：
      1) 校验掩码必须把 mode 三位一起比：0x3FE00000 == 0x29A00000 就是
         「64 位 + 前变址」，用更窄的掩码会把 stp x29,x30,[sp,#-0xd0]! 解成 .word；
      2) imm7 是 7 位有符号、按访问宽度缩放（64 位乘 8，32 位乘 4）。
         把 -0xd0 当无符号读会得到 +464，反汇编看上去「对」但偏移全错。
    """
    if (w & 0x3A000000) != 0x28000000:
        return None
    if (w & 0x3E000000) != 0x28000000:
        return None
    if (w >> 26) & 1:
        return None
    opc = (w >> 30) & 3
    if opc not in (1, 2):
        return None
    sf = (opc == 2)
    scale = 8 if sf else 4
    load = bool((w >> 22) & 1)
    mode = (w >> 23) & 3
    rt = w & 0x1F
    rn = (w >> 5) & 0x1F
    rt2 = (w >> 10) & 0x1F
    imm7 = sx((w >> 15) & 0x7F, 7) * scale
    nm = "ldp  " if load else "stp  "
    b = _reg(rn, True)
    a1 = _reg(rt, sf)
    a2 = _reg(rt2, sf)
    if mode == 1:
        return "%s %s,%s,[%s],#%d" % (nm, a1, a2, b, imm7)
    if mode == 2:
        return "%s %s,%s,[%s,#%d]" % (nm, a1, a2, b, imm7)
    return "%s %s,%s,[%s,#%d]!" % (nm, a1, a2, b, imm7)

def reg_shift_cmp(w):
    if (w & 0x1F200000) not in (0x0B000000, 0x2B000000, 0x0A000000, 0x6B000000):
        return None
    return (bool((w >> 31) & 1), (w >> 29) & 3, (w >> 16) & 0x1F,
            (w >> 22) & 3, (w >> 10) & 0x3F, (w >> 5) & 0x1F, w & 0x1F)


def csinc_csel(w):
    # 坑（LEDGER 2026-12-11 #9）：判据里那个 0x800 是 [11]，但 CSINC 的 o2 在 [10]，
    # 且 [11] 本来就是 0 —— 写 0x1FE00800 等于要求 bit11=1，永远匹配不上，
    # 于是 0x9A800400(csinc) 一路掉到 logic_reg 被解成 `and x0,x0,x0,lsr #1`。
    # 正确判据：sf/op 在 [31..30]、[29]=0、[28..21]=11010100、[15]=0、[11]=0，o2=[10]。
    if (w & 0x1FE00C00) == 0x1A800400:
        sf = bool((w >> 31) & 1)
        rm = (w >> 16) & 0x1F
        cond = (w >> 12) & 0xF
        rn = (w >> 5) & 0x1F
        rd = w & 0x1F
        if rn == 31 and rm == 31:
            return "cset  %s,%s" % (_reg(rd, sf), CC[cond ^ 1])
        if rn == 31:
            return "cinc  %s,%s,%s" % (_reg(rd, sf), _reg(rm, sf), CC[cond ^ 1])
        return "csinc %s,%s,%s,%s" % (_reg(rd, sf), _reg(rn, sf),
                                      _reg(rm, sf), CC[cond])
    if (w & 0x1FE00C00) == 0x1A800000:
        sf = bool((w >> 31) & 1)
        rm = (w >> 16) & 0x1F
        cond = (w >> 12) & 0xF
        rn = (w >> 5) & 0x1F
        rd = w & 0x1F
        nm = "csel "
        if rn == 31 and rm == 31:
            nm = "csdb "
        return "%s %s,%s,%s,%s" % (nm, _reg(rd, sf), _reg(rn, sf),
                                   _reg(rm, sf), CC[cond])
    return None


def tbz_tbnz(a, w):
    if (w & 0x7E000000) == 0x36000000:
        rt = w & 0x1F
        bit = ((w >> 31) & 1) << 5 | ((w >> 19) & 0x1F)
        nm = "tbnz " if (w >> 24) & 1 else "tbz  "
        return "%s w%d,#%d,0x%x" % (nm, rt, bit, a + sx((w >> 5) & 0x3FFF, 14) * 4)
    return None


def ldr_lit(a, w):
    if (w & 0x3B000000) != 0x18000000:
        return None
    opc = (w >> 30) & 3
    if opc == 3:
        return None
    rt = w & 0x1F
    tgt = a + sx((w >> 5) & 0x7FFFF, 19) * 4
    sf = (opc == 2)
    return "ldr   %s,0x%x   ; literal" % (_reg(rt, sf), tgt)


def ldr_str_u(a, w):
    if (w & 0x3B000000) != 0x39000000:
        return None
    size = (w >> 30) & 3
    opc = (w >> 22) & 3
    if opc > 1:
        return None
    imm = ((w >> 10) & 0xFFF) << size
    rt = w & 0x1F
    rn = (w >> 5) & 0x1F
    nm = "str" if opc == 0 else "ldr"
    mn = {(0, 0): "b", (0, 1): "h", (0, 2): "w", (0, 3): "x"}.get((0, size), "")
    sign = {(0, 0): "", (1, 0): "s", (2, 0): "s"}.get((opc, size), "")
    # size 3 用 64 位寄存器名；其余按位宽
    if size == 3:
        return "%s %s,[%s,#0x%x]" % (nm, _reg(rt, True), REGS64[rn], imm)
    return "%s %s%s,[%s,#0x%x]" % (nm, sign + mn, rt, REGS64[rn], imm)


def ldr_str_idx(a, w):
    if (w & 0x3B200000) != 0x38000000:
        return None
    size = (w >> 30) & 3
    opc = (w >> 22) & 3
    if opc > 1:
        return None
    imm = sx((w >> 12) & 0x1FF, 9)
    rn = (w >> 5) & 0x1F
    rt = w & 0x1F
    nm = "str" if opc == 0 else "ldr"
    r = _reg(rt, size == 3)
    b = REGS64[rn]
    # 坑：post-index 的 imm9 是「写回用的带符号偏移」，
    # str wzr,[x1],#-148 实际是 str wzr,[x1,#-0x94]! 再减 ——
    # 判据是 bit11=1（写回）而 bit10=0（前变址），顺序别搞反（历史上搞反过一次）。
    if (w >> 11) & 1:
        if (w >> 10) & 1:
            return "%s %s,[%s],#%d" % (nm, r, b, imm)
        return "%s %s,[%s,#%d]!" % (nm, r, b, imm)
    return "%s %s,[%s,#%d]" % (nm, r, b, imm)


def mov_wide(w):
    if (w & 0x1F800000) not in (0x12800000, 0x52800000, 0x72800000):
        return None
    opc = (w >> 29) & 3
    sf = bool((w >> 31) & 1)
    hw = (w >> 21) & 3
    imm16 = (w >> 5) & 0xFFFF
    rd = w & 0x1F
    nm = {0: "movn ", 2: "movz ", 3: "movk "}.get(opc, "mov? ")
    v = (~imm16 & 0xFFFF) if opc == 0 else imm16
    return "%s %s,#0x%x%s" % (nm, _reg(rd, sf), v,
                              (", lsl #%d" % (hw * 16)) if hw else "")


def bitfield(w):
    if (w & 0x1F800000) not in (0x13000000, 0x33000000, 0x53000000):
        return None
    return ((w >> 29) & 3, (w >> 16) & 0x3F, (w >> 10) & 0x3F,
            (w >> 5) & 0x1F, w & 0x1F)


def cmp_tst(w):
    if (w & 0x1F000000) == 0x6B000000 and (w & 0x1F) == 0x1F:
        return "cmp   %s,%s" % (_reg((w >> 5) & 0x1F, (w >> 31) & 1),
                                _reg((w >> 16) & 0x1F, (w >> 31) & 1))
    if (w & 0x1F000000) == 0x6A000000 and (w & 0x1F) == 0x1F:
        return "tst   %s,%s" % (_reg((w >> 5) & 0x1F, (w >> 31) & 1),
                                _reg((w >> 16) & 0x1F, (w >> 31) & 1))
    return None


def dump(blob, start, count, annotate=True):
    """反汇编一段，遇到 adrp+add 自动把目标地址的字符串贴成注释。"""
    out = []
    a = start
    for _ in range(count):
        w = blob.word(a)
        line = "0x%08x  %s" % (a, dis(a, w))
        if annotate and w is not None and (w & 0x9F000000) == 0x90000000:
            rd, off = adrp(w)[1], adrp(w)[2]
            page = (a & ~0xFFF) + off
            w2 = blob.word(a + 4)
            if w2 is not None:
                m = add_imm(a + 4, w2)
                if m and m[1] == rd:
                    s = blob.cstr(page + m[2])
                    if is_printable_ascii(s):
                        line += '   ; "%s"' % s
        out.append(line)
        a += 4
    return "\n".join(out)


def xref_adrp_add(blob, target):
    """扫描全文里 adrp+add 指向 target 的指令对，返回指令地址列表。"""
    hits = []
    n = len(blob)
    for o in range(0, n - 8, 4):
        a = blob.base + o
        w = struct.unpack_from("<I", blob.data, o)[0]
        if (w & 0x9F000000) != 0x90000000:
            continue
        rd, off = adrp(w)[1], adrp(w)[2]
        page = (a & ~0xFFF) + off
        for gap in (4, 8, 12):
            w2 = blob.word(a + gap)
            if w2 is None:
                continue
            m = add_imm(a + gap, w2)
            if not m:
                continue
            rd2, rn2, imm = m
            if rd2 == rd and rn2 == rd and page + imm == target:
                hits.append(a)
                break
    return hits


def find_string(blob, needle, align=1):
    """在整个镜像里找子串，返回 VA 列表（按 \\0 切分后的起点）。"""
    out = []
    pos = 0
    b = needle.encode("utf-8") if isinstance(needle, str) else needle
    while True:
        i = blob.data.find(b, pos)
        if i < 0:
            break
        if align == 4 and i % 4:
            pos = i + 1
            continue
        out.append(blob.base + i)
        pos = i + 1
    return out


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        print("用法: python a64lib.py <blob.bin> <base_hex> dis <addr_hex> <count>")
        print("      python a64lib.py <blob.bin> <base_hex> xref <string>")
        print("      python a64lib.py <blob.bin> <base_hex> str <string>")
        return 1
    blob = Blob(argv[0], int(argv[1], 16))
    cmd = argv[2]
    if cmd == "dis":
        print(dump(blob, int(argv[3], 16), int(argv[4], 0) if len(argv) > 4 else 16))
    elif cmd == "xref":
        for v in find_string(blob, argv[3], align=1):
            print("str @ 0x%x" % v)
            for h in xref_adrp_add(blob, v):
                print("   ref @ 0x%x" % h)
    elif cmd == "str":
        for v in find_string(blob, argv[3]):
            print("0x%x  %r" % (v, blob.cstr(v)))
    else:
        print("未知子命令 %s" % cmd)
        return 1
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main(sys.argv[1:]))
