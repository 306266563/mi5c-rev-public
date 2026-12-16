# 06 · DTB：15 段 FDT、板型表、Linux 驱动资料包

## 1. 先纠正一个数

`boot.img` 的 dtb 段（1,425,514 B）**不是一个 FDT，是 15 个**，按 magic `0xD00DFEED` 首尾相接：

| 段 | file 偏移 | 段 | file 偏移 |
|---|---:|---|---:|
| #0 | 0x0 | #8 | 0xb7722 |
| #1 | 0x19c46 | #9 | 0xcdf75 |
| #2 | 0x2d568 | #10 | 0xe479d |
| #3 | 0x43d52 | #11 | 0xfe351 |
| #4 | 0x5e67d | #12 | 0x1177ce |
| #5 | 0x7248f | #13 | 0x12aec5 |
| #6 | 0x8ad09 | #14 | 0x141754 |
| #7 | 0x9e3f8 | | |

（各段 dts 见 `data/dts/`，可自查。）

**boot.img 与 recovery.img 的 DTB 逐字节完全相同** → 平台通用，由 bootloader 运行时按 board id 选段。

## 2. 根节点属性

全部段：`compatible = "arm,song"`；`model` 两种 —— **Abies 11 段**（#0,2,3,5,7,8,9,10,11,13,14）与 **Banks 4 段**（#1,4,6,12）。根上还带 `board-ids` / `soc-classes` / `soc-ids` / `soc-types`。

## 3. 15 段板型表（§20.1）

| 段 | model | board-ids | soc-id | 面板 | 电池 | 触摸 | 存储 |
|---|---|---|---:|---|---|---|---|
| 0 | Abies | 0x7,0x8,0xa | 1 | tianma j1 fhd video gff | 4000 mAh | ft5x46 | dw-mshc |
| 1 | Banks | 0x0 | 2 | jdi j1 fhd cmd incell | – | synaptics dsx | dw-mshc + ufshc |
| 2 | Abies | 0xb | 1 | jdi j1 fhd cmd incell | 2600 mAh | synaptics dsx | dw-mshc |
| 3 | Abies | 0x5 | 1 | tianma j1 fhd video gff | 4000 mAh | ft5x46 | dw-mshc |
| 4 | Banks | 0x3 | 2 | jdi j1 fhd cmd incell | – | synaptics dsx | dw-mshc + ufshc |
| 5 | Abies | 0x0 | 1 | tianma j1 fhd video gff | – | ft5x46 | dw-mshc |
| 6 | Banks | 0x2 | 2 | jdi j1 fhd cmd incell | 2810 mAh | synaptics dsx | dw-mshc + ufshc |
| 7 | Abies | 0x1 | 1 | tianma j1 fhd video gff | – | ft5x46 | dw-mshc |
| 8 | Abies | 0xc | 1 | jdi j1 fhd cmd incell | 2810 mAh | synaptics dsx | dw-mshc |
| 9 | Abies | 0x6,0x9 | 1 | jdi j1 fhd cmd incell | 2600 mAh | synaptics dsx | dw-mshc |
| 10 | Abies | 0x3 | 1 | tianma j1 fhd video gff | 4000 mAh | ft5x46 | dw-mshc |
| 11 | Abies | 0x2 | 1 | tianma j1 fhd video gff | – | ft5x46 | dw-mshc |
| 12 | Banks | 0x1 | 2 | jdi j1 fhd cmd incell | 2810 mAh | synaptics dsx | dw-mshc + ufshc |
| 13 | Abies | 0xd,0xe | 1 | jdi j1 fhd cmd incell | 2810 mAh | synaptics dsx | dw-mshc |
| 14 | Abies | 0x4 | 1 | tianma j1 fhd video gff | 4000 mAh | ft5x46 | dw-mshc |

### 3.1 ★ 小米 5C（meri）是哪些段

判据三条同时成立：① 面板 `jdi j1 fhd cmd incell dsi panel`；② 触摸 `synaptics,dsx-i2c`；③ 有 `/gpio_keys/dome`（正面 Home 键）+ 相机 `song,ov12870`(12MP) + `song,ov8865`(8MP)。

→ **meri = DTB #2 / #8 / #9 / #13**（board-ids `0x6 / 0x9 / 0xb / 0xc / 0xd / 0xe`）。

另一半 Abies 段（#0/#3/#5/#7/#10/#11/#14）是**天马屏 + FocalTech 触摸 + 4000mAh + 无 Home 键**的另一台设备。

### 3.2 两个硬结论

1. **Abies 没有 UFS，只有 eMMC**（`pinecone,song-dw-mshc` ×4）；`pinecone,song-ufshc` 只出现在 Banks 段。
2. **两代小米 5C 硬件**：2600 mAh 版（充电 IC `ti,bq25892`，board-id 0x6/0x9/0xb）与 2810 mAh 版（充电 IC `ti,bq25898c`，board-id 0xc/0xd/0xe）。
   - 真机核对：`adb shell cat /proc/device-tree/board-ids` 或 `fastboot getvar board-id`。

## 4. `/chosen` 与内存地图

**DTB#0 的 `/chosen`**：

```
bootargs    = "androidproduct.model=Tanggula androiddirac.config_path=/vendor/etc/audio/tanggula/diracmobile.config"
stdout-path = serial3:115200n8
```

→ 这里的 `androidproduct.model`（不是标准 `androidboot.*`）且写的是 **Tanggula** 而 DTB#0 的 model 是 **Abies** —— **自相矛盾，判定为构建模板残留**。其余 14 个 FDT 没有 `bootargs`。

**内存**：

```
/memory:  base = 0x0    size = 0xc0000000   → 3072 MB
```

`/reserved-memory`（abies 版）：

| 节点 | base | size | 备注 |
|---|---|---:|---|
| `bridgemem@71e00000` | 0x71e00000 | 16 MB | shared-dma-pool, no-map |
| `logomem@7ee00000` | 0x7ee00000 | 16 MB | logo 缓冲，开机后仍占 |
| `modemmem@00000000` | 0x0 | 128 MB | no-map |
| `ramoops@7fe00000` | 0x7fe00000 | 2 MB | pstore 崩溃日志 |
| `tl420ipc@f808f000` | 0xf808f000 | 4 KB | shared-dma-pool |
| `tl420mem@7e800000` | 0x7e800000 | 4 MB | TL420 modem 芯片 |

## 5. 自研 IP 与买来的 IP

自研（`pinecone,`）：`song-i2s`、`song-dw-mshc`、`abies-tsens` / `banks-tsens`、**`rpmsg-song-mc`**（AP↔Modem，312–922 MHz）、`song-pd` 电源域。

买来的：Synopsys DesignWare（`snps,dw-apb-uart`、`snps,dw-apb-ssi`、`snps,designware-i2c`）、ARM（`arm,primecell`、`arm,coresight-etmv4`、`arm,coresight-tmc`）。

→ 移植利好：DesignWare 在主线 Linux 都有驱动（`8250_dw.c` / `spi-dw-mmio.c` / `i2c-designware-*.c` / `dw_mmc*.c`）。难的是松果自研那部分。

关键寄存器地址：eMMC `fa640000.mmc`、USB `fa300000.usb`、GPU `fa100000.gpu`。

## 6. CPU / GPU 调频表（DTB #13）

**小核 cluster（`/cpus/opp_table0`）**：460.8 / 624 / 1248 MHz @ 900–950 mV
**大核基础（`/cpus/opp_table4`）**：1248 / 1558 / 1843.2 MHz

**大核 5 组电压表（`opp_table4_1` ~ `opp_table4_5`，按 eFuse 速度等级选）**：

| 频率 | _1 | _2 | _3 | _4 | _5 |
|---|---:|---:|---:|---:|---:|
| 1843200000 | 925000 | 925000 | 925000 | 950000 | 975000 |
| 1950000000 | 970000 | 970000 | 970000 | 975000 | 1000000 |
| 2002000000 | 985000 | 985000 | 985000 | 1000000 | 1025000 |
| 2106000000 | 1025000 | 1025000 | 1025000 | 1025000 | 1050000 |
| 2158000000 | 1050000 | 1050000 | 1050000 | 1070000 | 1100000 |

→ 大核最高 **2.158 GHz**（`init.abies.rc` 的 `max 2197000` 是 cpufreq 档位，DTB 给到 2.158 GHz）。**5 组电压表 = 5 个工艺/PVT 档**，靠 eFuse 选。

**GPU（`opp_table1`~`opp_table5`，312–921.6 MHz）**：

| 频率 | 1 | 2 | 3 | 4 | 5 |
|---|---:|---:|---:|---:|---:|
| 312000000 | 770000 | 800000 | 800000 | 800000 | 800000 |
| 468000000 | 780000 | 815000 | 820000 | 830000 | 840000 |

## 7. 驱动资料包

`DTB#0` 的真实属性覆盖：`compatible=163` / `reg=132` / `clocks=84` / `clock-names=84` / `interrupts=56` / `pinctrl-names=32` / `pinctrl-0=32` / `status=16` / `resets=16` / `operating-points-v2=8` / `reset-names=7` / `vdd-supply=6` / `interrupt-names=5`。

- 唯一确实缺失的是 `power-domains` —— 松果用自研 `pinecone,song-pd` 机制代替。
- 全 DTB 统计（旧版 dump 的记录，现仓库无对应文件）：596 compatible / 2750 属性 / 524 clock / 165 regulator / 48 reset / 70 pinctrl / 89 GPIO / 51 thermal / 148 DVFS。

复现：

```bash
python tools/dump_dtb.py out/boot/dtb.bin out/dts
python tools/dtb_diff.py out/dts/dtb00.dts out/dts/dtb02.dts
```

（仓库 `data/dts/` 放了其中 8 段 dts：dtb00/01/02/03/08/09/13/14，由本工具重新 dump：字符串输出为 `<b1 b2 ..>` 字节形式，无 U+FFFD。）

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「DTB 只有 8 个」 | 早期只看了一部分偏移 | **15 个** |
| 「DTB 只有 compatible/model/reg，缺 clocks/resets/pinctrl」 | 解析器只提取白名单 | 完整解析后包含 clocks 84 / resets 16 / pinctrl 等 |
| 「root 的 `model` 是空的」 | 同因 | 实际 `"Abies"` / `"Banks"` |
| 「小米 5C 用 UFS」 | 看内核配置推的 | meri 是 eMMC；UFS 只在 Banks |
| 「DTB#0 的 bootargs 说明了本机机型」 | `Tanggula` 与 `Abies` 矛盾 | 判为构建模板残留 |
