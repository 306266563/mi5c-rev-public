# 01 · 分区表与刷机脚本（packet layout）

> 本节资料全部来自固件包根目录的 `flash_all*.sh` / `.bat` 与 `images/partition.txt`（这些文件**不在仓库里**，是 `.img` 包的一部分）。仓库里能校对的只有 `data/` 下的 `dts/` 与 `*.txt` 纯文本。

## 1. 固件包标识

固件包目录名：

```
meri_images_V11.0.3.0.NCJCNXM_20191125.0000.00_7.1_cn
```

根目录 `misc.txt`（77 B）：

```
device=song
build_number=V11.0.3.0.NCJCNXM
userdata_version=20191125.0000.00
```

**注意设备代号是 `song`（平台名），不是 `meri`（机型名）。** 这一点与 build.prop 一致：

```
ro.build.flavor=song-user
ro.product.model=song
ro.product.device=song
ro.board.platform=song
ro.product.mod_device=meri
```

→ **平台 = `song`，机型 = `meri`**；`abies` / `banks` 是板型族。

## 2. `partition.txt`（18 项）

`images/partition.txt` 列 18 个分区。其中**能写进 OTA 的只有 14 个镜像**；另外 6 个分区是出厂预烧，刷机脚本**永远不会碰**：

| 分区 | 是否在包里 | 是否被刷机脚本烧 | 说明 |
|---|---|---|---|
| modemarm / modemdsp | ✅ | ✅ | 基带双分区，最先烧 |
| boot / recovery | ✅ | ✅ | 内核 + ramdisk + dtb |
| system / cust / cache | ✅ | ✅ | |
| userdata | ✅ | ✅（`except_data_storage` 版跳过） | |
| misc / firstboot / trustzone / secondboot | ✅ | ✅（**最后三个烧**） | 启动链本体 |
| `persist` | ✅（空白 ext4 模板） | ❌ | 出厂持久数据，OTA 不动 |
| **`amt`** | ❌ | ❌ | 射频校准 + IMEI/SN 等设备标识 |
| **`ddr` / `ddrfw` / `mac` / `meta`** | ❌ | ❌ | 出厂预烧；`meta` 是 `/data` 的 forceencrypt 元数据，**擦掉用户数据永久报废** |

→ 移植/改机时必须原样保留这 6 个分区。

## 3. `flash_all.sh` 的严格顺序

```
① fastboot getvar stage | grep "stage: romboot"
   → 若命中：fastboot boot images/firstboot.img && sleep 10
② fastboot flash modemarm   images/modemarm.bin
③ fastboot flash modemdsp   images/modemdsp.bin
④ fastboot flash boot       images/boot.img
⑤ fastboot flash system     images/system.img
⑥ fastboot flash userdata   images/userdata.img      （except_data_storage 版跳过这步）
⑦ fastboot flash cust       images/cust.img
⑧ fastboot flash recovery   images/recovery.img
⑨ fastboot flash cache      images/cache.img
⑩ fastboot flash misc       images/misc.img
⑪ fastboot flash firstboot  images/firstboot.img
⑫ fastboot flash trustzone  images/trustzone.img
⑬ fastboot flash secondboot images/secondboot.img
⑭ fastboot reboot
```

三条顺序含义：

1. **`firstboot` → `trustzone` → `secondboot` 放最后**。一旦被替换，设备立刻进入新启动链；前面 `boot`/`system` 没写好就会砖。
2. `modemarm`/`modemdsp` 最前，它们是纯数据分区。
3. `userdata` 在 `system` 之后、`cust` 之前；与 `flash_all_except_data_storage.sh` 的唯一差异就是这一步。

「`stage: romboot`」分支的含义见 §4。

## 4. 两级 fastboot 与 `stage` 的作用

```sh
fastboot getvar stage 2>&1 | grep "stage: romboot"
if [ $? -eq 0 ] ; then fastboot $* boot `dirname $0`/images/firstboot.img && sleep 10; fi
```

- **一级 = ROM bootloader（`stage: romboot`）**：DDR 尚未初始化，不能 `flash` 分区，只能 `fastboot boot` 把镜像加载到片内 SRAM 运行。
- **二级 = firstboot 提供的 fastboot**：功能完整的 LK 阶段，负责 DDR 训练、存储栈、GPT/FDT、`load_image`。
- 因此标准流程是：`getvar stage` 探测 → 若在 `romboot`，先 `fastboot boot firstboot.img` 进内存跑起来完成 DDR 初始化 → `sleep 10` 等切换 → 之后才能 flash。
- `sleep 10` 是固定等待，**切换没有握手信号**，靠时间兜底。

**移植含义**：新 bootloader 必须提供等价的 `stage` 变量（返回非 `romboot` 值，或返回 `romboot` 且支持 `fastboot boot`）。

## 5. `flash_all_lock.sh` 只多一行

```sh
fastboot $* oem lock
if [ $? -ne 0 ] ; then echo "Oem lock error"; exit 1; fi
fastboot $* reboot
```

`oem lock` 不写分区，只改 keystore（擦除 `signature` 键）。解锁同理。详见 [03-lock-chain.md](03-lock-chain.md)。

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「缺失 4 个分区（ddr/ddrfw/mac/meta）」 | 漏看了 `amt` 与 `persist` 也不在 flash 脚本里 | 刷机脚本不动 **6 个**分区：amt、persist、ddr、ddrfw、mac、meta |
| 「`firstboot` 只是启动链第一级」 | 没注意到 `stage: romboot` 分支的 `fastboot boot` | firstboot 是**两级 fastboot** 的第二级载体，RAM-only 可调 |
