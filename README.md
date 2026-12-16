# 小米 5C（meri / abies / banks）启动链与固件结构逆向笔记

> 硬规则：`adrp` 立即数 `immlo = (w >> 29) & 3`、`immhi = (w >> 5) & 0x7FFFF`、`imm = (immhi << 2) | immlo`；函数起点判定 `w & 0xFFC07BFF == 0xA9807BFD`；字符串按 `\0` 正向切。

> 一个自筹的单人逆向工程记录：小米 5C（代号 **meri**，平台 **abies**/**banks**，松果 SoC）从分区表、bootloader、验签链、内核配置到 DTB 与相机链路的静态分析成果。
> **仓库里不含任何固件二进制**——只有文档、脚本、以及可以逐行校对的纯文本数据。镜像请自备。

---

## 一句话结论（本轮修正）

小米 5C 的启动链不是高通、也不是 MTK 的现成方案，而是**小米与松果自研的靴子**：ROM 里 firstboot 拉起 secondboot（LK 的 fork），解锁靠 **RSA Token + SN 绑定**，验签主体是**静态链接的 BoringSSL**；整条链上最薄的一环不在密码学，而在 **keystore 里的 4 字节开关 `skip-verify`**——不过门开的条件是 **eFuse 的 soc-id 字段 == 0**（未烧样片），不是「谁都能跳过」（见 `docs/04-verity.md`、`docs/03-lock-chain.md`）。

## 五条硬结论

| # | 结论 | 凭什么 |
|---|---|---|
| 1 | **bootloader 是小米/松果自研**，非高通（无 XBL/ABL）、非 MTK（无 preloader/lk 标准栈）。ROM 拆成 firstboot（293,648 B）与 secondboot（1,745,832 B），后者是 LK 的 fork（见 `docs/01`、`docs/02`） | ROM 镜像切分 + 字符串与函数结构比对 |
| 2 | **解锁走 RSA Token + SN 绑定**：token 与设备序列号绑定，解锁状态落在 efuse 与 keystore 两处，详见 `docs/03-lock-chain.md` | secondboot 内 token 解析与 SN 比较路径 |
| 3 | **验签链静态链接 BoringSSL**，boot 验签在 secondboot 内完成，`pubkey-hash` 与 `res/keys` 中的公钥口径一致，详见 `docs/04-verity.md` | 符号与字符串交叉引用 |
| 4 | **`skip-verify` 是 keystore 中一个 4 字节 flag**：启动时 `0x6004440` 段读 eFuse word、`ubfx` 取 `soc-id`（bits[20:16]）；**soc-id==0（未烧/样片）才写 `skip-verify=1` 跳过 boot 验签**；非 0 走正常 RSA 验签。读串地址 VA `0x6058b8b`，`keystore_read` 在 `0x6032320`，读回值落在栈上 `[x29,#0x3c]`，`cbnz` 分支出去 `return 0`（§172.5） | 反汇编取证，逐条见 `evidence/README.md` |
| 5 | **内核 `CONFIG_MODULE_SIG` 未开而 `CONFIG_MODULES=y`**，`4.9.27-264133-g960f0b7`；同时 **53 个 `*_SONG` 私有驱动全部 built-in**（UFS、ION 等子系统与上游存在错配，见 `docs/05-kernel.md`） | 从内核镜像里解出的 config（125,301 B），见 `data/kernel-config.txt` |

---

## 仓库结构

```
mi5c-rev-public/
├─ README.md                  ← 你正在看的这页
├─ LICENSE                    文档 CC BY-SA 4.0 / 脚本 MIT（双许可）
├─ NOTICE                     版权与"镜像自备"声明
├─ CONTRIBUTING.md            提 issue、勘误、证据等级要求
├─ .gitignore                 挡掉一切 *.img *.bin *.so 等二进制
├─ docs/                      拆自主报告的十篇文档
│   ├─ README.md              导航与阅读顺序
│   ├─ 00-overview.md         一句话结论 + 五条硬结论 + 启动链全景
│   ├─ 01-partition-layout.md 分区表与 flash_all.sh 流程
│   ├─ 02-boot-images.md      boot/recovery header、ramdisk、dtb
│   ├─ 03-lock-chain.md       解锁链：token / SN / efuse / keystore
│   ├─ 04-verity.md           验签链：boot_verifier、skip-verify、pubkey-hash
│   ├─ 05-kernel.md           4.9.27 配置、53 个 *_SONG 驱动、UFS/ION 错配
│   ├─ 06-dtb.md              15 段 DTB、板型表、驱动资料包
│   ├─ 07-system.md           system/cust 分析、签名机制、TEE TA
│   ├─ 08-camera.md           相机链路（DTB / HAL sensor 表 / v5122）
│   ├─ 09-unknowns.md         未解项 + 每条的验证方法
│   └─ 10-toolchain.md        环境与踩坑（PowerShell 引号、段落映射公式…）
├─ tools/                     复现脚本（全部可从原始镜像冷启动跑通）
│   ├─ unpack_boot.py         boot/recovery header 切分
│   ├─ unsimg.py              sparse → raw（支持小米私有 chunk 0xCAC3）
│   ├─ dump_dtb.py / dtb_diff.py  dts 反编译与 dts 对比
│   ├─ xref_str.py            adrp+add 字符串交叉引用（对 LK 二进制）
│   ├─ scan_sensors.py        HAL sensor 表字符串线索（非完整 ELF 解析）
│   └─ extract_ikconfig.py    IKCFG_ST/ED → zlib → 配置文本（打到 stdout）
├─ data/                      纯文本、可校对、不含固件
│   ├─ kernel-config.txt      解出的内核配置（125,301 B）
│   ├─ kernel-symbols.txt
│   ├─ kernel-full-inventory.txt
│   ├─ firstboot.txt / secondboot.txt
│   ├─ unlock-hits-secondboot.txt
│   └─ dts/dtb00-abies … dtb14（8 段；字符串为 `<b1 b2 ..>` 字节形式）
└─ evidence/
    └─ README.md              证据格式：文件 + 偏移 + 命令 + 输出片段
```

> `data/` 只收**可校对文本**：下载下来 `grep` 一下就能验证这里有没有瞎说。任何 `.img` / `.bin` / `.so` 都不在仓库里。
> ⚠️ 本仓库**只做静态分析**：不提供固件、不提供解锁 token 或签名工具、不提供刷机步骤，也不对任何设备做任何操作。
> ⚠️ 结论分级照实标：**实测 / 反汇编取证 / 推断 / 未解**。「skip-verify 非零即放行」这条是反汇编取证，不是「任何手机都能解锁」的保证——判据是 eFuse 里的 soc-id（见下）。

---

## 从哪看起

| 你想知道的事 | 打开 |
|---|---|
| 这东西到底是什么、靠不靠得住 | [`docs/00-overview.md`](docs/00-overview.md) |
| 分区怎么切、刷机脚本干了什么 | [`docs/01-partition-layout.md`](docs/01-partition-layout.md) |
| boot / recovery 镜像的头部结构 | [`docs/02-boot-images.md`](docs/02-boot-images.md) |
| 解锁为什么这么难、token 怎么被校验 | [`docs/03-lock-chain.md`](docs/03-lock-chain.md) |
| **`skip-verify` 这个开关是怎么回事** | [`docs/04-verity.md`](docs/04-verity.md) + [`evidence/README.md`](evidence/README.md) |
| 内核配置、私有驱动清单 | [`docs/05-kernel.md`](docs/05-kernel.md) |
| DTB 里的板型与硬件描述 | [`docs/06-dtb.md`](docs/06-dtb.md) |
| 系统分区、签名、TEE TA | [`docs/07-system.md`](docs/07-system.md) |
| 相机为什么难搞 | [`docs/08-camera.md`](docs/08-camera.md) |
| 哪些还没弄明白 | [`docs/09-unknowns.md`](docs/09-unknowns.md) |
| 这几个脚本为什么这么写 | [`docs/10-toolchain.md`](docs/10-toolchain.md) |

---

## 怎么复现

前提：**你自己准备一份小米 5C 的官方固件包**（Fastboot 线刷包或卡刷包，`.tgz` / `.zip`）。本仓库不分发固件，也不给任何镜像下载链接。

```bash
git clone https://github.com/306266563/mi5c-rev-public.git mi5c-rev-public
cd mi5c-rev-public

# 0. 准备环境
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install pyelftools capstone

# 1. 解固件包，把 *.img 放到 scratch/（scratch/ 已在 .gitignore 里）
mkdir -p scratch && tar -xf /path/to/官方固件包.tgz -C scratch/

# 2. sparse 镜像还原成 raw（注意：小米私有 chunk 0xCAC3，simg2img 不认）
python tools/unsimg.py scratch/system.img scratch/system-raw.img

# 3. boot / recovery 头部切分，取出 kernel、ramdisk、dtb
python tools/unpack_boot.py scratch/boot.img scratch/boot/

# 4. 从 kernel 里解出 IKCONFIG（打到 stdout，重定向即可）
python tools/extract_ikconfig.py scratch/boot/kernel > data/kernel-config.txt

# 5. DTB 反编译 + 差异矩阵
python tools/dump_dtb.py scratch/boot/dtb scratch/dts/
python tools/dtb_diff.py scratch/dts/dtb00.dts scratch/dts/dtb02.dts

# 6. 对 secondboot 做字符串交叉引用，自己找 skip-verify
python tools/xref_str.py scratch/secondboot-payload.bin 0x6000000 skip-verify

# 7. HAL sensor 表（基于 ELF 的字符串线索，非完整解析）
python tools/scan_sensors.py scratch/system-raw.img
```

**验收标准**：第 4 步产出的 `data/kernel-config.txt` 应当是 **125,301 字节**，且能在里面 grep 到 `CONFIG_MODULES=y` 与缺失的 `CONFIG_MODULE_SIG`；第 6 步应当命中 VA `0x6058b8b` 附近那组 `adrp`/`add`。对不上就说明你手上的固件版本不同——那正是提 issue 的好材料，见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

具体命令行参数、常见报错与踩坑，统一写在 [`docs/10-toolchain.md`](docs/10-toolchain.md)。

---

## 许可

双许可，按内容性质分：

- **`docs/`、`README.md`、`NOTICE`、`CONTRIBUTING.md`、`evidence/` 下的文字** → CC BY-SA 4.0（署名 + 相同方式共享）。
- **`tools/` 下的脚本、`data/` 下的派生数据文件** → MIT。

详见 [`LICENSE`](LICENSE)。

---

## 这个仓库不做什么

1. **不提供固件**。没有任何 `.img` / `.bin` / `.so` / `.ta`，也不提供镜像下载链接。
2. **不提供解锁 token、签名工具或可用的绕过载荷**。文档只描述机制（哪个函数读哪个 flag、分支怎么走），不含可直接作用于设备的成品。
3. **不提供刷机步骤**。分区表与脚本流程是分析对象，不是操作手册。
4. **不代表小米公司、松果电子或任何官方立场**，与上述公司无关。

---

## 如何引用

```
mi5c-rev-public: Reverse engineering notes on the Xiaomi Mi 5C (meri / abies / banks)
boot chain, verification chain and firmware layout. Version 0.1.0-docs.
```

学术或文章引用建议带上被引结论对应的 `docs/` 篇目与 `evidence/` 里的取证编号，例如：

> 「secondboot 的 boot 验签由 keystore 中 4 字节 `skip-verify` flag 控制」——见 `docs/04-verity.md`，取证 E-0001。

---

## 证据等级

这个仓库的每条结论都标了等级：**实测 / 反汇编取证 / 推断 / 未解**。README 里这五条硬结论属于前两档；`docs/09-unknowns.md` 里的条目属于第三、四档，并且每条都写了"怎样验证它"。请别把第四档当成结论引用。格式说明见 [`evidence/README.md`](evidence/README.md)。
