# 02 · boot / recovery 镜像：header、内核、ramdisk、DTB

## 1. Android boot header（标准 AOSP 布局）

| 字段 | 偏移 | boot.img | recovery.img |
|---|---|---:|---:|
| magic | 0x00 | `ANDROID!` | 同 |
| kernel_size | 0x08 | 19,106,304 | 同 |
| kernel_addr | 0x0C | 0x0A080000 | 同 |
| ramdisk_size | 0x10 | 9,859,328 | **14,006,528** |
| ramdisk_addr | 0x14 | — | 同 |
| second_size | 0x18 | 0 | 0 |
| tags_addr | 0x20 | 0x0E000000 | 同 |
| page_size | 0x24 | 0x1000 | 同 |
| dtb_size | 0x28 | 1,425,514 | 同 |
| dtb_addr | 0x2C | 0x0E041134 | 同 |
| cmdline | 0x40 | 见下 | 见下 |

- `boot.img` cmdline：`firmware_class.path=/vendor/firmware printk.devkmsg=on buildvariant=user`
- `recovery.img` cmdline：`androidboot.selinux=permissive firmware_class.path=/vendor/firmware printk.devkmsg=on`
  → **recovery 关 SELinux**。

`second_size` 为 0，说明 boot header 里没有单独的 second stage；secondboot 是独立分区（§01）。

## 2. 内核

- **未压缩 ARM64 Image**（`ARM\x64` @ 0x38），可直接解。
- 版本字符串（boot / recovery 相同）：

```
Linux version 4.9.27-264133-g960f0b7 (soon@Soon6401) (gcc version 4.9 20150123 (prerelease) (GCC) ) #1 SMP PRE...
```

- 编译机主机名 `Soon6401`，用户 `soon`。
- 内核里的 `IKCFG_ST` @ file 0xa1bb98、`IKCFG_ED` @ 0xa2291f，中间是 28,031 B 的 gzip，`zlib.decompress(blob, 31)` 解出 125,301 B 配置文本（见 [05-kernel.md](05-kernel.md)）。
- **DTB 是 15 个 FDT 首尾相接**（magic `0xD00DFEED`），需要按 magic 逐个切开（见 [06-dtb.md](06-dtb.md)）。

## 3. `/chosen` 里的自定义参数（secondboot 写入）

secondboot 运行时向 `/chosen` 追加：

```
androidboot.serialno=%s      androidboot.cpuid=%s
androidboot.secureboot=%u    androidboot.cpub-freq=%u
androidboot.corner-info=%u   androidboot.gpu-volt=%u
androidboot.cpul-volt=%u     androidboot.verifiedbootstate=%s
androidboot.veritymode=%s
/chosen/efuse-version  /chosen/soc-class  /chosen/soc-type  /chosen/soc-id
/chosen/cpub-volt-boost /chosen/cpub-freq /chosen/cpub-leak
/soc-classes /soc-types /soc-ids
```

以及芯片溯源字段：`wafer-id` `lot-id` `die-x` `die-y` `corner-info`，序列号格式 `0x%06x%08x`。

**注意**：`androidboot.verifiedbootstate` 在本机型上只有 `green` / `orange` 两个值，`androidboot.veritymode` 只有 `enforcing` / `logging`。见 [04-verity.md](04-verity.md) §5。

## 4. 末尾的 ASN.1 签名容器

boot.img 与 recovery.img 结尾各有一段签名容器：

- `boot-tail.bin` 1,354 B；`recovery-tail.bin` 1,358 B。
- 两者**逐字节只差 4 处**（偏移 4 / 1081 / 1083 / 1085）。

ASN.1 DER 结构（`SEQUENCE 1350`）：

```
SEQUENCE {
  INTEGER 1
  SEQUENCE { x.509 证书 }          ← Yoyodyne, Inc. / San Narciso, California
                                     CN=Yoyodyne, OU=Yoyodyne Mobility
                                     RSA-2048，自签名
  OCTET STRING 256 B                ← RSA 签名
  SEQUENCE 1.2.840.113549.1.1.11    ← sha256WithRSA
  SEQUENCE { IA5String "/boot" }    ← 签名对象
  INTEGER 0x017dc000 (25,001,984)   ← 被签数据长度 = kernel_size + ramdisk_size 之类
}
```

证书主题与 AOSP AVB 测试密钥模板一致（`Yoyodyne, Inc.` / `San Narciso, California`），是**测试/模板证书**，不是小米的生产签名。

> 复现：解出 boot.img 后看最后 N 字节，`openssl asn1parse -inform der` 即可。注意 `unpack_boot.py` 的切分不会自动剥离这段尾。

## 5. ramdisk 与 fstab

`boot.img` 的 ramdisk 是 gzip 的 cpio（Android 7.1 格式）。解出后可见：

- `fstab.abies`（1,943 B）/ `fstab.banks`（1,491 B），以及指向它们的符号链接：

```
fstab.meri      -> /fstab.abies
fstab.abies-evb -> /fstab.abies
fstab.altun     -> /fstab.abies
fstab.banks-evb -> /fstab.banks
fstab.godwin    -> /fstab.banks
```

- `init.abies.rc`（3,371 B）/ `init.banks.rc`，数量 22 个 rc 文件。

`init.abies.rc` 关键片段（全文见主报告 §63.1）：

```
on post-fs
    swapon_all /fstab.abies
    write /proc/sys/vm/page-cluster 0
on property:persist.sys.aries.power_profile=middle
    start song-thermal
on property:persist.sys.aries.power_profile=high
    stop song-thermal
```

——这是 §42 里「`song-thermal` 只有 start/stop 却找不到 service 定义」悬案的结案路径：它由 `init.<board>.rc` 的 `power_profile` 属性触发。

## 6. 复现命令（仓库内）

```bash
python tools/unpack_boot.py boot.img out/boot
python tools/extract_ikconfig.py out/boot/kernel.bin data/kernel-config.txt   # 应 125,301 B
python tools/dump_dtb.py out/boot/dtb.bin out/dts
```

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「DTB 只有 compatible/model/reg，缺 clocks/resets/pinctrl」 | 早期解析器只提取属性白名单的一部分 | 完整 FDT 解析后，DTB#0 的属性覆盖：`compatible` 163、`reg` 132、`clocks` 84、`clock-names` 84、`interrupts` 56、`pinctrl-names` 32、`pinctrl-0` 32、`status` 16、`resets` 16 |
| 「root 的 `model` 是空的」 | 同样因为解析器只看白名单 | 实际是 `"Abies"` / `"Banks"`，另带 `board-ids` / `soc-classes` / `soc-ids` / `soc-types` |
| 「boot header 里 `ramdisk_addr` 有意义」 | 该字段未使用 | 留着不影响解析，但不要据此推导内存布局 |
