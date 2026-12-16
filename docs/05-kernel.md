# 05 · 内核：4.9.27 配置、53 个 `*_SONG` 驱动、UFS/ION 错配

## 1. 配置从哪来

`boot-kernel.bin`（19,106,304 B）里搜 `IKCFG_ST` / `IKCFG_ED`：

```
IKCFG_ST @ 0xa1bb98
IKCFG_ED @ 0xa2291f
gz 段 28,031 B，zlib.decompress(blob, 31) → 125,301 B
```

产出 `data/kernel-config.txt`：**4,825 行 / 125,301 B / 1,375 个 `CONFIG_` 条目**。统计：

| 形态 | 数量 |
|---|---:|
| `=y` | 1,307 |
| `=m` | 2（`EFIVAR_FS`、`LCD_CLASS_DEVICE`） |
| `is not set` | 2,494 |

第一行：`# Linux/arm64 4.9.27 Kernel Configuration`。

→ **几乎所有驱动都是 built-in**，与 system 分区 0 个 `.ko` 互证。

## 2. 53 个 `*_SONG` 驱动（全部 built-in，源码不公开）

```
ARCH_SONG=y                    ARM_SONG_CCI_DEVFREQ=y        ARM_SONG_CPUFREQ=y
ARM_SONG_DEVFREQ=y             ARM_SONG_MC_DEVFREQ=y         DEVFREQ_EVENT_SONG_BWMON=y
EXTCON_SONG_PMIC=y             GPIO_SONG=y                   HWSPINLOCK_SONG=y
I2C_SONG=y                     ION_SONG=y                    IR_SONG=y
LEDS_SONG_PMIC=y               MALI_PLATFORM_SONG_SOC=y      MALI_VPU_SONG=y
MIPI_SONG=y                    MMC_DW_SONG=y                 PCIE_SONG=y
PINCTRL_SONG=y                 POWER_RESET_SONG=y            POWER_RESET_SONG_PMIC=y
PWM_SONG=y                     REGULATOR_SONG=y              REGULATOR_SONG_PMIC=y
RTC_DRV_SONG_PMIC=y            SCSI_UFS_SONG=y               SND_SONG_CARD=y
SND_SONG_DCOMPR=y              SND_SONG_DPCM=y               SND_SONG_I2S=y
SND_SONG_I2S_DP=y              SND_SONG_PCM=y                SND_SONG_PDM=y
SND_SONG_TPLG=y                SND_SONG_UTILS=y              SONG_CAMERA=y
SONG_CAMERA_DEBUG=y            SONG_CAMERA_SENSOR=y          SONG_CLK=y
SONG_DMA=y                     SONG_EFUSE=y                  SONG_MBOX=y
SONG_MODEM=y                   SONG_PD=y                     SONG_PMIC=y
SONG_PMIC_ADC=y                SONG_REMOTEPROC=y             SONG_RESET=y
SONG_SPD=y                     SONG_SUSPEND=y                SONG_TEE=y
SONG_THERMAL=y                 USB_SONG_PHY=y
```

（共 53 个。用 `grep -c SONG data/kernel-config.txt` 自查。）

## 3. 存储：内核编了 UFS，但小米 5C 用的是 eMMC

```
SCSI_UFSHCD=y / SCSI_UFSHCD_PLATFORM=y / SCSI_UFS_SONG=y   → 内部存储走 UFS？
MMC=y / MMC_BLOCK=y / MMC_DW=y / MMC_DW_PLTFM=y / MMC_DW_SONG=y
```

**但 DTB 显示 meri 只有 `pinecone,song-dw-mshc`（eMMC），`pinecone,song-ufshc` 只出现在 Banks 段**（见 [06-dtb.md](06-dtb.md)）。

→ 结论：**内核编了 UFS 驱动，但小米 5C 实际使用 eMMC**。UFS 是给另一颗松果芯片（Banks）准备的。

文件系统：`EXT4_FS=y`、`EXT4_FS_ENCRYPTION=y`、`EXT4_ENCRYPTION=y`、`EXT4_FS_SECURITY=y`、`VFAT_FS=y`。
**`F2FS` / `EROFS` / `SQUASHFS` / `OVERLAY_FS` 全部未开**（Android 7 时代特征）。

## 4. 安全：全开，唯独模块签名没开

```
DM_VERITY=y         DM_VERITY_FEC=y     DM_CRYPT=y          DM_BUFIO=y
SECURITY=y          SECURITY_SELINUX=y  SECURITY_SELINUX_DEVELOP=y
SECURITY_PERF_EVENTS_RESTRICT=y         HARDENED_USERCOPY=y
INTEGRITY=y         INTEGRITY_AUDIT=y   KEYS=y
RANDOMIZE_BASE=y    RANDOMIZE_MODULE_REGION_FULL=y
TEE=y               OPTEE=y             SONG_TEE=y
# CONFIG_MODULE_SIG is not set
```

**`CONFIG_MODULE_SIG` 未开 + `CONFIG_MODULES=y` + `MODULE_UNLOAD=y`** → 真机上可以 `insmod` 任意未签名 `.ko`，也可以 `rmmod`。

## 5. 未启用的关键功能（同样是情报）

`SQUASHFS`、`OVERLAY_FS`、`DEVTMPFS`、`MAC80211`、`NFC`、`KVM`、`XEN`、`ACPI`、`NUMA`、`HIBERNATION`、`KASAN`、`UBSAN`、`CORESIGHT`、`ARCH_QCOM`、`ARCH_SPRD`、`ARCH_EXYNOS` 全部 `is not set`。

- `ARCH_QCOM` / `ARCH_SPRD` / `ARCH_EXYNOS` 未开 → 芯片就是松果 `ARCH_SONG`。
- **`MAC80211` 未开但 Wi-Fi 照常工作** → 走 Broadcom 私有 full-MAC 驱动（bcmdhd 风格）。
- `KASAN`/`UBSAN`/`LOCKDEP` 全未开 → 内核没有运行时内存检查。

## 6. Android 子系统

```
ANDROID=y                  ANDROID_BINDER_IPC=y    ASHMEM=y
ION=y                      ION_SONG=y              ION_OF is not set
SW_SYNC_INTERIM=y          SYNC=y                  ANDROID_LOW_MEMORY_KILLER=y
ANDROID_PARANOID_NETWORK=y
```

→ 内存分配器是 **ION**（不是 DMA-BUF heaps）。ANDROID_BINDER_DEVICES = `"binder,hwbinder,vndbinder"`。

## 7. 调度与性能

```
SCHED_WALT=y          SCHED_TUNE=y             SCHED_AUTOGROUP=y
CGROUP_SCHEDTUNE=y    CPU_FREQ_DEFAULT_GOV_SCHED=y
SCHED_MC=y            SCHED_HRTICK=y
ARM_SONG_CPUFREQ=y    ARM_SONG_DEVFREQ=y       ARM_SONG_MC_DEVFREQ=y
DEVFREQ_EVENT_SONG_BWMON=y                     MALI_DEVFREQ=y
NR_CPUS=10
```

→ 调频/调压全走 `*_SONG` 私有实现，**通用 cpufreq-dt 用不了**。
`NR_CPUS=10` 是 SoC 家族上限，本机实际 8 核（见 [06-dtb.md](06-dtb.md)）。

**★ 翻案（§157.3）：KASLR 是打开的** —— `RANDOMIZE_BASE=y`。早期「KASLR 没开」的结论被 ikconfig 推翻。

## 8. 内核基本信息

```
ARM64=y            ARM64_PAGE_SHIFT=12    ARM64_4K_PAGES=y
ARM64_VA_BITS=39   ARCH_DMA_ADDR_T_64BIT=y
ARM64_DMA_USE_IOMMU=y  KERNEL_MODE_NEON=y
LOCALVERSION=""     LOCALVERSION_AUTO=y
DEFAULT_HOSTNAME="(none)"
ARCH_MMAP_RND_BITS=18   ARCH_MMAP_RND_COMPAT_BITS=11
```

版本：`4.9.27-264133-g960f0b7`（GCC 4.9 20150123）。

## 9. 移植含义

| 错配 | 后果 |
|---|---|
| Android 12+ 已移除 ION | `ION` + `ION_SONG` 必须自己搬过去，否则显示/摄像头/编解码栈全废 |
| Android 12+ 用 `dma-fence` | `SYNC` + `SW_SYNC_INTERIM` 要迁移 |
| `F2FS`/`EROFS`/`OVERLAY_FS` 未开 | Android 12+ 依赖 EROFS/OverlayFS，升级时必须补 |
| `KASAN`/`UBSAN`/`LOCKDEP` 未开 | 写驱动排错更难 |
| `MODULE_SIG` 未开 | 移植时若要开启，得同时签 `.ko`，否则老驱动全失效 |

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「KASLR 没开」 | 没解 `IKCFG_ST` | `RANDOMIZE_BASE=y`，KASLR 打开 |
| 「内核是 4.9，所以 ION 是主线的一部分」 | 4.9 内 ION 是 staging，但 Android 12+ 已删 | 升级时要自己搬 ION |
| 「`SCSI_UFS_SONG=y` ⇒ 小米 5C 用 UFS」 | DTB 反编译后看板型 | meri 用 eMMC（`pinecone,song-dw-mshc`），UFS 只在 Banks |
| 「`CONFIG_MODULE_SIG` 开着」 | 从 `MODULE_SIG` 字面推的 | `is not set`（`grep` 可验证） |
