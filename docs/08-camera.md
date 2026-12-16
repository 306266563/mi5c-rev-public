# 08 · 相机、传感器、GPS：自研 HAL 的边界

## 1. 相机（`libpinecamera_{abies,banks}.so`，纯自研）

| 库 | 大小 | 函数数 |
|---|---:|---:|
| `lib/libpinecamera_abies.so` | 417,284 B | 231 |
| `lib/libpinecamera_banks.so` | 349,308 B | 231 |
| `lib64/libpinecamera_abies.so`（64 位版） | — | — |

- **两个库（abies / banks）函数名一一对应** → 同一份源码针对 ISP v5122 / v5622 编译两次。
- ELF32 / arm，符号表完整未剥离，可逐函数对照移植。

### 1.1 通信：Linux Media Controller + V4L2 subdev（不是 Android camera3 私有接口）

| 层 | 关键函数 |
|---|---|
| Media Controller | `media_open`(1,232 B) / `media_setup_link` / `media_parse_pad` / `media_parse_link` / `media_get_entity_by_{name,id}` |
| 封装 | `media_lib_init` / `media_lib_find_*` / `media_lib_enum_*` |
| 拓扑 | `cam_node_create` / `cam_node_setup` / `cam_link_apply` / `camera_node_ioctl` |
| V4L2 subdev | `v4l2_subdev_open` / `_get/set_format` / `_get/set_selection` / `_get/set_frame_interval` / `v4l2_subdev_parse_setup_formats`(1,212 B) |

→ **相机 HAL 与内核 ISP 驱动之间是标准 Linux Media/V4L2 接口**（`/dev/mediaX` + `/dev/v4l-subdevX`），不是 Android 私有 ioctl。**移植含义**：内核只要提供等价 Media/V4L2 节点，HAL 可原样搬。

### 1.2 内存：ION + 松果 `pine_mem_*`

`ion_open/close/alloc/free/map/share/alloc_fd/import` ＋ `pine_mem_alloc/free/set_name/sync/sync_range/mmap/munmap/notify/set_usage/get_usage` ＋ `vb_init/exit/alloc/free`（video buffer 池）。

→ 相机缓冲走 **ION**，与 `ION_SONG`、`mali_gralloc_ion_*` 同一套。

### 1.3 ISP 固件加载与寄存器直写（HAL 侧）

`pine_camera_relaunch_fw`(320 B)、`download_isp_setting`、`isp_config_mapping`、`fill_cfg_by_label_idx`、`sort_isp_regs`、`find_label_index`、`linear_interp`、**`pine_camera_read_reg{,8,16,32}` / `pine_camera_write_reg{,8,16,32}`**、`get_regval_buf_by_label`(644 B)、`merge_lenc_data`(812 B)、`pine_camera_get_blc`、`pine_camera_set_td_dns` / `_set_adv_dns`、`pine_camera_proc_yuv`、`encode_vre_tag_core`(420 B)。

→ **HAL 能直接读写 ISP 寄存器**：内核驱动把寄存器窗口通过 ioctl 暴露给 HAL。**ISP 调参逻辑在 HAL 侧**，内核只需寄存器通道 + Media/V4L2 节点。

### 1.4 AAA 算法全在 HAL 侧

| 域 | 关键函数 |
|---|---|
| AE | `pine_camera_get_ae_info`(760 B) / `set_metering_roi` / `constraint_aeag` / `set_expo_bias` |
| AF | `pine_camera_gyro_trigger_af`(672 B)（陀螺仪辅助触发）/ `auto_focus` / `set_af_roi` / `motor_slack`(112 B) |
| AWB | `set_cctwb`(412 B) / `set_iso` |
| 画质 | `set_{contrast,saturation,sharpness,brightness,anti_banding,scene_mode}` |
| HDR | `calc_hdr_ratio`(328 B) / `get_bright_weight`(376 B) |
| 闪光灯 | `calc_flash_aaa_status`(**1,496 B**，本库最大) / `estimate_flash_brightness` |
| OTP/PDAF | `pine_camera_set_ext_otp`(1,264 B) / `scale_pd_otp`(728 B) |
| 其它 | `marco_exist`(48 B)（源码拼错 macro）/ `cvector_*`（自写动态数组 20 个） |

→ **AE/AF/AWB/HDR/闪光灯/OTP 全在 HAL**；内核 ISP 驱动只给寄存器与数据通路。**移植时相机算法不用动。**

### 1.5 编译特征

- ELF32 arm，带 EABI 软浮点辅助例程（`__udivsi3` / `__aeabi_uidivmod` / `__divdi3` / `__lshrdi3` …）→ 没开硬浮点除法。
- 符号表完整未剥离。

## 2. 传感器（`lib64__hw__sensors.song.so` 187,520 B / 339 函数）

**= AOSP 官方 `hardware/libhardware/modules/sensors` + IIO 后端 + 内嵌 Yamaha YAS537 椭球校准算法**。类全部在 `android::` 命名空间：

| 类 | 方法 |
|---|---|
| `SensorManager` | `probeSensors`(636 B) / `probeHardwareSensors`(1,160 B) / `activate`(768 B) / `readEvents`(348 B) / `setDelay` / `calibrate` / `extraCommand` |
| `SensorBase` | `initCheck` / `publishEvents` / `setDelay` / `getFd` |
| `HardwareSensor` | `getSample` / `getVectorSample` / `initScale`(252 B) / `readEvents`(236 B)（构造参数是 **`iio_device`**） |
| `VirtualSensor` / `EventBuffer` / `AlgoManager` | `getAlgo` |
| `AccelerometerSensor` / `GyroscopeSensor` / `LightSensor` / `ProximitySensor` | `loadOffsetFromFile` / `storeOffsetToFile` / `calibrate` |
| `SensorContext` / `SortedVector<key_value_pair_t<int,SensorContext*>>` | 容器 |

**磁力计 YAS537 官方校准算法（内嵌）**：

| 函数 | 大小 | 作用 |
|---|---:|---|
| `calc_ellipsoid` | 12,352 B | 椭球拟合（硬磁校准核心） |
| `yas_cwg_update_mag` | 6,448 B | 磁力计更新（陀螺辅助） |
| `solve3_with_constraint` | 3,356 B | 带约束三元方程 |
| `yas_cwm_update` | 2,872 B | 磁力校准主更新 |
| `calc_distortion` | 1,748 B | 畸变计算 |
| `prepare_for_ellipsoid` | 848 B | 预处理 |
| `yas_cwg_update_gyro` / `yas_cwg_clear_buffer` | 940 / 136 B | 陀螺辅助 |
| `yas_cwm_init/set_threshold/set_offset`、`yas_cwm_rd_*`、`yas_cwm_sb_*`、`cal_process_sample` | | 状态管理 |

**唯一松果定制**：`Magnetic_Set_Delay`（其余都是 Yamaha/AOSP 标准）。

**总线映射（与 `ueventd.abies.rc` 闭合）**：

| 传感器 | 总线 |
|---|---|
| BMI120 / BMI160（加速度+陀螺） | SPI3（`f9015000.ssi/spi_master/spi3/spi3.0/iio:device*`） |
| YAS537（磁力）/ AK09911 | i2c-7（`f9006000.i2c`，YAS537 @0x2e，AK09911 @0x0d） |
| LTR559（环境光+接近） | i2c-7 @0x23 |

同族：`lib64__hw__keystore.song.so`（35,056 B / 33 函数）= AOSP `TeeKeymasterDevice`（Keymaster1 HAL），纯标准实现。

## 3. GPS（`gps.song.so` = Broadcom GpsiClient + 薄代理层）

- Broadcom `GpsiClient` 中间件（`GeofenceControllerState` / `GeofenceStateMachine` / `Thread` / `GpsHalGetTimer`）。
- 松果写的 `proxy_gps_*`（~30 个）：把 `gps_device_t` 请求转发给 GpsiClient。
- 与 `glgps -c /system/etc/gpsconfig.xml` 守护进程通过命名管道通信。
- `gpsconfig.xml`：Broadcom **GL47531**，`/dev/ttyS1` 921600，gpio113，`FRQ_PLAN_26MHZ_2PPM`，SUPL `supl.google.com:7276`，HULA 传感器融合 `HulaSensorMask=0x09`。

→ 移植时上游 Broadcom GPS 代码可作基线，松果只定制了 `proxy_*`。

## 4. 其它自研 / 第三方 HAL 边界

| 库 | 归属 |
|---|---|
| `libcameraservice.so`（1,551 / 2,152 函数） | AOSP 标准 |
| `libmorpho_panorama_gp.so`（1,307） | 日本 Morpho 全景算法（第三方） |
| `libDiracAPI_SHARED.so` / `libdirac.so` | Dirac 音效（第三方，protobuf-c 配置） |
| `lib_fpc_tac_shared.so` | FPC 指纹（`fpc1020`） |
| `libTFA989x.so` | NXP TFA98xx 功放（第三方） |

## 5. 复现

```bash
python tools/scan_sensors.py out/system/lib64/hw/sensors.song.so
# → 列出上面的类/函数表
```

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「camera HAL 走 Android 私有 ioctl」 | 符号里有 `media_*` / `v4l2_subdev_*` | 标准 **Linux Media/V4L2** |
| 「ISP 调参在内核」 | `pine_camera_write_reg*` 在 HAL 库 | 调参在 HAL，内核只给寄存器通道 |
| 「sensors.song 是松果自研 HAL」 | 类全在 `android::` 且与 AOSP 同名 | **AOSP 官方 HAL + IIO 后端**，只加了 YAS537 算法 |
| 「GPS HAL 是松果自研」 | 符号里有 Broadcom GpsiClient | Broadcom 官方 + ~30 个 `proxy_gps_*` 薄代理 |
