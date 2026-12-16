# 07 · system / cust：签名机制、TEE TA、包裹关系

## 1. Sparse 镜像

`system` / `cust` / `cache` / `persist` / `userdata` 都是 Android sparse（魔数 `0xED26FF3A`）。

| 分区 | chunk 数 |
|---|---:|
| system | 6,235 |
| cust | 130 |
| cache | 17 |
| persist | 12 |
| userdata | 57 |

- **非标准 chunk type `0xCAC3`**（RAW+CRC 变体，非 AOSP 标准 0xCAC1/0xCAC2）——小米私有变体。**标准 `simg2img` 可能不认**，需要自写解析器（`tools/unsimg.py` 处理了）。
- 反稀疏后 `persist`/`cache`/`userdata` 是纯 ext4（superblock `0xEF53`）。

## 2. system 分区里有什么

- system 里**0 个 `.rc`**（`init.rc` 等全在 boot ramdisk）；只有 `/etc/init/*.rc` 的 27 个 Android 7 标准服务。
- system 里 **0 个 `.ko`**（与内核 built-in 互证）。
- 4950 个 `unlock`、1268 个 `avb`、47 个 `oem_unlock`、6 个 `ro.secure`、2 个 `dm-verity` 字符串（多为 SELinux 策略/系统属性）。
- `/recovery-from-boot.p`（224,718 B，magic `IMGDIFF2`）：OTA 更新后把 recovery 恢复原版的差分包。改过 boot/recovery 的设备上做 OTA 会被它覆盖回来。

## 3. cust 分区的独立签名

cust（`/cust/cn/`）自带一套完整性签名，与 dm-verity 无关：

- 每个定制 APK 配一个 512 字节 `.sig`，内容是 **256 字节 RSA-2048 签名的 hex 字符串**（512 个 ASCII hex 字符）。
- `/cust/cn/sign_customized_applist`（6,362 B）：每行 `<apk 绝对路径> <512 字符 hex 签名>`。
- `customized_applist`（275 B）：10 个定制 APK 清单（BaiduMap / BaiduIME / MiTalk / duokan / MiSmartHome / qiyi / vipshop / XMRemoteController / MiGalleryLockscreen / iflytek 输入法）。
- `cust.prop`（266 B）：`ro.miui.region=CN`、`ro.miui.mcc=9460`、`ro.miui.mnc=9999`、`ro.miui.cust_variant=cn`、`ro.build.hardware.version=V1`。

**推论**：改 cust 里任一 APK，`.sig` 立即失配 → MIUI 判篡改。

## 4. TEE 与 TA

- `trustzone.img`（398,876 B）是 **OP-TEE 镜像**：`magic="OPTE"`、`version=1`、`arch=1`、`init_size=398,848`、**`init_load_addr=0x08000000`**、`init_mem_usage=4,104,256`。与 boot header 的 `trustzone kernel_addr=0x8000000` 一致。
- `/vendor/tee/` 两个 TA：`vendor__tee__89dcd122-3177-46ac-8e11522708a0c225.ta`（839,800 B）与 `vendor__tee__9614f3df-cdef-4de8-bcd3cc549512f403.ta`（888,716 B）。
- TA 头 16 字节：`magic=0x4F545348`（ASCII `HSTO`）、`u32@+4=0`、`u32@+8=payload_size`、`u32@+12=0x70004830`、`u32@+16=0x01000020` → **Trustonic Kinibi TA 容器格式**。
- **TEE 架构**：Trustonic Kinibi（`/vendor/firmware/tl420.fw`，3,151,415 B），镜像头保留 `OPTE` magic（OP-TEE 派生）。
- **两个 TA 不是加密容器，是明文 ELF32 ARM**（§72 的三次定性改正：先判 Trustonic 加密容器 → 后核实为明文 ELF32 ARM）。

## 5. 其它关键文件

| 文件 | 大小 | 说明 |
|---|---:|---|
| `/etc/mdb_pub.key` | 272 B | RSA-1024 公钥（PKCS#8 PEM），配 `/etc/mdbversion`=1 |
| `/etc/gpsconfig.xml` | 4,449 B | GPS = Broadcom GL47531，`/dev/ttyS1` 921600，gpio113，`FRQ_PLAN_26MHZ_2PPM`，SUPL `supl.google.com:7276` |
| `/etc/android_model_facea.dat` | 270,358 B | 人脸模型 A |
| `/etc/android_model_faceg.dat` | 2,394,770 B | 人脸模型 G |
| `/etc/face_model.txt` | 620,549 B | 人脸模型文本参数 |
| `/etc/amt.pcm` | 3,564,476 B | 音频产测 PCM |
| `/etc/apns-conf.xml` | 922,609 B | 全球 APN 表 |
| `/etc/media_codecs*.xml` | 5 个 | 编解码能力表（对应 VPU `.fwb`） |
| `/etc/ota_skip_apps` | 424 B | OTA 保留 App 清单 |
| `/etc/checklist/products/Altun_config_*.xml` | ~4.8 KB × N | 产测清单（6 种） |
| `/etc/miui_feature/default.conf` | 203 B | MIUI 特性开关 |

## 6. 设备能力清单

`/etc/permissions/` 41 个 XML（`android.hardware.*` 声明）—— 这是「这台机器有什么能力」最权威的清单。**待办 T199-3**：把 41 个全列在 `data/`。

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「TA 是 Trustonic 加密容器」 | 两次后续核实（§72/§73）：容器里的载荷就是明文 ELF32 ARM | **明文 ELF32 ARM**，可直接反汇编 |
| 「system 分区的 `.rc` 是启动配置」 | system 里 0 个 `.rc` | `.rc` 全在 boot ramdisk |
| 「cust 走 dm-verity」 | cust 自带 `.sig` + 签名清单，与 dm-verity 无关 | **独立 per-APK RSA-2048 签名** |
| 「`mcc=9460`/`mnc=9999` 是某运营商」 | 不是任何真实运营商 | 通用占位值，实际由 SIM 决定 |
