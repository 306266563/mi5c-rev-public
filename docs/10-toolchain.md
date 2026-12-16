# 10 · 工具链与复现

所有脚本只用 Python 标准库，不需要 binwalk、simg2img、dtc、Ghidra。

## 1. 环境要求

- Python 3.8+（本仓库在 3.12 上跑过）。
- 不需要任何第三方包。`tools/a64lib.py` 是自带的 A64 反汇编器（纯 Python）。

## 2. 从固件包到可分析的产物

```bash
mkdir -p out

# ① 解 sparse（system.img / cust.img / cache.img / persist.img / userdata.img）
python tools/unsimg.py system.img out/system.raw
#    注意：小米私有 chunk type 0xCAC3，simg2img 可能不认，用这个脚本

# ② 解 boot / recovery
python tools/unpack_boot.py boot.img out/boot
#    → out/boot/kernel.bin / ramdisk.cpio / dtb.bin / boot-header.txt
python tools/unpack_boot.py recovery.img out/recovery

# ③ 内核配置
python tools/extract_ikconfig.py out/boot/kernel.bin
#    → 打到 stdout；重定向到 data/kernel-config.txt（应为 125,301 B）

# ④ DTB（15 段 FDT）
python tools/dump_dtb.py out/boot/dtb.bin out/dts
#    → out/dts/dtb00.dts … dtb14.dts + out/dts/inventory.txt（仓库里放的是 8 份 dtb00-abies 等）

# ⑤ 两个 DTB 版本对比
python tools/dtb_diff.py out/dts/dtb00.dts out/dts/dtb02.dts
```

## 3. 反汇编与交叉引用

```bash
# 函数级扫描（secondboot / trustzone 等 ELF 或裸镜像）
python tools/a64_scan.py out/firstboot/firstboot-payload.bin 0x0

# 字符串交叉引用
python tools/xref_str.py out/secondboot/secondboot-payload.bin 0x6000000 skip-verify
# 只给 adrp+add 所在地址（不输出 bl 调用点，需自己看调用行）
```

`a64lib.py` 的硬规则（来自 §1471.10）：

- `adrp` 立即数：`immlo = (w >> 29) & 3`，`immhi = (w >> 5) & 0x7FFFF`，`imm = (immhi << 2) | immlo`，目标页 = `(pc & ~0xFFF) + (imm << 12)`。
- 函数起点判定：`w & 0xFFC07BFF == 0xA9807BFD`（`stp x29,x30,[sp,#-N]!` 一类序言）。
- 字符串按 `\0` 正向切。
- `xref_adrp_add` 要允许 `adrp` 与 `add` 之间夹 1~2 条指令：实测 `0x602e6ec`(adrp) 与 `0x602e6f4`(add) 中间隔着 `0xb816cc3f`，扫描按 gap=4/8/12 三档试。

## 4. 传感器 HAL 符号表

```bash
python tools/scan_sensors.py out/system/lib64/hw/sensors.song.so
# → 打表：类名 / 方法 / 大小，见 docs/08-camera.md §2
```

## 5. `data/` 里放了什么

| 文件 | 来源 |
|---|---|
| `kernel-config.txt` | `extract_ikconfig.py` 的产物，原样 |
| `kernel-symbols.txt` | 内核符号表（`/proc/kallsyms` 格式） |
| `kernel-full-inventory.txt` | 内核字符串/inventory 统计 |
| `dts/` | `dump_dtb.py` 的产物：其中 8 段 dts（dtb00/01/02/03/08/09/13/14），字符串为 `<b1 b2 ..>` 字节形式 |
| `firstboot.txt` | firstboot 的 ASCII 串表（≥4 字符） |
| `secondboot.txt` | secondboot 的 ASCII 串表 |
| `unlock-hits-secondboot.txt` | secondboot 里解锁相关串的 xref 筛选 |

> `data/` 里只有 `*.txt` 与 `*.dts`，`.gitignore` 有 `!data/*.txt` / `!data/dts/*.dts` 例外。

## 6. 从主报告迁移的脚本

原始分析用过的这些脚本（在主报告附录 A 里有记录）：`mi5c_tool.py`（A64 子集解码器，`is_prologue` 掩码与 `adrp` 算式在里面）、`hal_cam.py`、`fdt_dump.py`、`sparse_unpack.py`。需要时可向主报告取回。

## 7. 常见错误

| 症状 | 原因 | 解 |
|---|---|---|
| `zlib.error` 解 IKCFG | 用了 `bits=-15` | 用 `zlib.decompress(blob, 31)`（自动识别 gzip） |
| sparse 解包失败 | chunk type `0xCAC3` 小米私有 | 用 `tools/unsimg.py` |
| `unpack_boot.py` 找不到 dtb | 该机 `dtb_size` 字段为 0 的旧头 | 用本机字段（`dtb_size@0x28`）；本机非 0 |
| 字符乱码 | Windows 控制台 cp936 | 重定向到文件再读 |

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「用 `simg2img` 就行」 | 小米私有 chunk type `0xCAC3` | 用仓库的 `unsimg.py` |
| 「Ghidra 必需」 | 本机有自写 A64 子集解码器，够读解锁链 | 不依赖 Ghidra（但内核部分用 Ghidra 更快） |
