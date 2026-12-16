# 00 · 总览：小米 5C 启动链到底长什么样

> 一句话结论：**小米 5C 的启动链是小米/松果自研的一套靴子（firstboot + secondboot/LK fork），密码学部分是认真的（RSA Token + SN 绑定、静态链接 BoringSSL 验签），但整条链的最终放行权交给了一个 keystore 里的 4 字节开关 `skip-verify`。**

这一篇可以独立读完。读完你应该能回答：这机器从上电到内核起来，中间过了几道关、每道关由哪段代码把守、哪道关是硬的、哪道关是软的。

---

## 1. 五条硬结论

| # | 结论 | 等级 | 详见 |
|---|---|---|---|
| 1 | **bootloader 是小米/松果自研**，非高通（没有 XBL/ABL 那套），非 MTK（没有 preloader/lk 标准栈）。ROM 由 firstboot（293,648 B）拉起 secondboot（1,745,832 B），后者是 **LK 的 fork**——保留了 LK 的工程骨架（`aboot.c` 那一层的调用习惯、`boot_linux()` 之类的函数分工），但认证部分重写过 | 实测 + 反汇编取证 | [01](01-partition-layout.md)、[02](02-boot-images.md) |
| 2 | **解锁走 RSA Token + SN 绑定**：解锁 token 与设备序列号绑定签发，换机即失效。解锁状态同时体现在 efuse 与 keystore 两处 | 反汇编取证 | [03](03-lock-chain.md) |
| 3 | **验证链静态链接 BoringSSL**：验签主体在 secondboot 内部完成，`pubkey-hash` 与 `res/keys` 中的公钥口径一致；没有独立的 TEE 验签往返 | 反汇编取证 | [04](04-verity.md) |
| 4 | **`skip-verify` 是 keystore 里一个 4 字节 flag，但不是无条件放行**：启动时 0x6004440 段从 eFuse word 用 ubfx 取 soc-id（bits[20:16]），**仅当 soc-id==0（未烧/样片）才写 skip-verify=1**；非 0 走正常 RSA 验签（§172.5）。字符串 VA `0x6058b8b`，读函数 `keystore_read` 在 `0x6032320`，读回值落在栈帧 `[x29,#0x3c]`，`cbnz w1` 命中即 `return 0`（放行） | 反汇编取证 | [04](04-verity.md)、[evidence](../evidence/README.md) |
| 5 | **内核 `CONFIG_MODULE_SIG` 未开，而 `CONFIG_MODULES=y`**：`Linux 4.9.27-264133-g960f0b7` 的配置里模块机制是开着的，但模块签名校验没编进去；同时 **53 个 `*_SONG` 私有驱动全部 built-in**，不存在可加载的厂商模块 | 实测（从镜像解出的 config） | [05](05-kernel.md) |

> **等级怎么读**：实测 = 命令跑出来就是那样，你也能跑出一样的结果；反汇编取证 = 从官方无符号二进制反汇编推出来的完整逻辑链，没有动态验证；推断 = 有旁证但没有直接证据；未解 = 归入 [09](09-unknowns.md)。定义详见 [evidence/README.md](../evidence/README.md)。

---

## 2. 启动链全景

```
                       上电 / 复位
                           │
                           ▼
        ┌──────────────────────────────────────┐
        │  片内 BootROM（SoC 掩膜里，不可改）  │
        │  只认签名过的下一级；跳到 firstboot  │
        └──────────────────────────────────────┘
                           │
                           ▼
        ┌──────────────────────────────────────┐
        │  firstboot          293,648 B        │
        │  · 极小的早期初始化                  │
        │  · UART / 时钟 / DRAM 最基础训练     │
        │  · 把 secondboot 拉起来              │
        │  · 本身几乎没有策略判断              │
        └──────────────────────────────────────┘
                           │
                           ▼
        ┌──────────────────────────────────────┐
        │  secondboot       1,745,832 B        │
        │  LK 的 fork，**整条链的主脑**        │
        │                                      │
        │  ┌────────────────────────────────┐  │
        │  │ A. 设备身份                    │  │
        │  │    SN / efuse 读取             │  │
        │  ├────────────────────────────────┤  │
        │  │ B. 解锁判断（见 03）           │  │
        │  │    RSA Token ⇄ SN 绑定校验     │  │
        │  │    → 解锁状态写 keystore/efuse │  │
        │  ├────────────────────────────────┤  │
        │  │ C. Boot 验签（见 04）          │  │
        │  │    ┌──────────────────────┐    │  │
        │  │    │ 读 keystore 的      │    │  │
        │  │    │ 4B flag "skip-verify"│    │  │
        │  │    │ VA 0x6058b8b        │    │  │
        │  │    │ keystore_read       │    │  │
        │  │    │   @0x6032320        │    │  │
        │  │    └──────────┬───────────┘    │  │
        │  │        非零 ──┴── 为零         │  │
        │  │          │         │           │  │
        │  │     return 0   BoringSSL 验签  │  │
        │  │     （放行）   （RSA + SHA）   │  │
        │  └────────────────────────────────┘  │
        │  D. 镜像加载：kernel + ramdisk + dtb │
        └──────────────────────────────────────┘
                           │
                           ▼
        ┌──────────────────────────────────────┐
        │  Linux 4.9.27-264133-g960f0b7        │
        │  · CONFIG_MODULES=y                  │
        │  · CONFIG_MODULE_SIG 未开            │
        │  · 53 个 *_SONG 驱动全 built-in      │
        │  · UFS / ION 与上游存在错配          │
        └──────────────────────────────────────┘
                           │
                           ▼
                    Android system
```

### 2.1 A→C 这一段的关键认知

1. **B 和 C 是两个独立的关**。解锁（B）解决的是"这块 boot 分区能不能写"，验签（C）解决的是"这块 boot 分区里的东西能不能跑"。设计上 B 通过后 C 的常规路径才会被走通，但 `skip-verify` 让 C 有了一条**不依赖 B 结果**的短路——这是这套设计最反常的地方。
2. **C 关的密码学部分没有漏洞**。RSA 验签走 BoringSSL，公钥硬编在 secondboot 里，与 `res/keys` 的公钥口径一致。要绕，只能绕"要不要验"，不能绕"验得对不对"。
3. **`skip-verify` 不是调试端口，是常规路径**。它被 `keystore_read` 正常读取，读不到就是零（走验签），读到非零就放行。这意味着写入它的能力等价于对 boot 分区的完全控制权——具体写入路径见 [03](03-lock-chain.md)。

---

## 3. 关键数字表

> 下表所有数字都可在 `data/` 下对应文件里核对；未在本文核实过的，只给指代不给数字。

### 3.1 引导 ROM

| 项目 | 数值 | 来源 |
|---|---|---|
| firstboot 大小 | **293,648 B** | 镜像切分，见 [01](01-partition-layout.md) |
| secondboot 大小 | **1,745,832 B** | 镜像切分，见 [01](01-partition-layout.md) |
| secondboot 基因 | LK fork | 反汇编观察，见 [02](02-boot-images.md) |
| `skip-verify` 字符串 VA | **`0x6058b8b`** | 见 [evidence E-0001](../evidence/README.md) |
| `keystore_read` 地址 | **`0x6032320`** | 见 [evidence E-0001](../evidence/README.md) |
| `skip-verify` flag 宽度 | **4 字节** | 见 [evidence E-0001](../evidence/README.md) |

### 3.2 验签

| 项目 | 数值 | 来源 |
|---|---|---|
| 密码学库 | BoringSSL，**静态链接** | 符号与字符串，见 [04](04-verity.md) |
| 公钥来源 | `res/keys`（recovery 公钥） | 见 [04](04-verity.md) |
| 验签公钥口径 | `pubkey-hash` 一致 | 见 [04](04-verity.md) |

### 3.3 内核

| 项目 | 数值 | 来源 |
|---|---|---|
| 完整版本串 | `Linux version 4.9.27-264133-g960f0b7 (soon@Soon6401) (gcc version 4.9 20150123) #1 SMP PREEMPT Wed Nov 14 20:13:18 CST 2018` | 见 [evidence E-0002](../evidence/README.md) |
| 版本串文件偏移 | **`10551400`** | 见 [evidence E-0002](../evidence/README.md) |
| IKCONFIG 起止 | `IKCFG_ST` @ **10599320** / `IKCFG_ED` @ **10627359** | 见 [evidence E-0002](../evidence/README.md) |
| 解出配置大小 | **125,301 B** | 见 [evidence E-0002](../evidence/README.md)；比对 `data/kernel-config.txt` |
| 编译时间 | 2018-11-14 20:13:18 CST | 版本串内 |
| 编译器 | gcc 4.9 20150123 | 版本串内 |
| `CONFIG_MODULES` | **y** | `data/kernel-config.txt` |
| `CONFIG_MODULE_SIG` | **未开** | `data/kernel-config.txt` |
| `*_SONG` 私有驱动 | **53 个，全 built-in** | 见 [05](05-kernel.md) |

### 3.4 设备树

| 项目 | 数值 | 来源 |
|---|---|---|
| DTB 段数 | **15 段** | 见 [06](06-dtb.md)；其中 8 段 dts 在 `data/dts/` |
| 各段用途与板型映射 | 见 [06](06-dtb.md) | — |

> 分区表里每个分区的名字、大小、顺序，全部在 [01-partition-layout.md](01-partition-layout.md) 的表格里，本文不重复——那份表比这里更细，也更该被核对。

---

## 4. 这个仓库里什么最值钱

不是"能解锁"这种结果，而是下面三样：

1. **证据格式**。每条结论都能追到"哪个文件的哪个偏移、用什么命令、看到什么"。见 [evidence/README.md](../evidence/README.md)。
2. **撤回记录**。`docs/` 每篇末尾都有「反例与撤回记录」，记着这条结论先被什么假说带偏、后来用哪条证据推翻的。只看答案看不到这个。
3. **未解清单 + 验证方法**。[09-unknowns.md](09-unknowns.md) 里每一条都写了"怎样验证它"，这是最合适的接手入口。

---

## 5. 读完这篇之后

| 你想往哪走 | 下一篇 |
|---|---|
| 看固件包解开后的分区结构 | [01-partition-layout.md](01-partition-layout.md) |
| 直接看那个 4 字节开关的完整分支 | [04-verity.md](04-verity.md) |
| 看解锁 token 怎么和 SN 绑 | [03-lock-chain.md](03-lock-chain.md) |
| 看内核配置的全貌 | [05-kernel.md](05-kernel.md) |
| 找一条未解项开工 | [09-unknowns.md](09-unknowns.md) |

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 一度认为 secondboot 是某家第三方 LK 的直接编译产物（保留原厂版本号即可确认） | 认证相关函数是重写的，形制与上游 LK 的 `aboot` 层不一致；版本号被裁剪 | 判定为 **LK 的 fork**，而非直接编译产物 |
| 一度认为 `skip-verify` 是调试用的临时开关（如 fastboot 参数或环境变量） | 它由 `keystore_read` 正常读取、落栈后立即分支，是一条常规控制流 | 判定为 **keystore 中的持久 4 字节 flag** |

完整的逐条撤回与勘误记录，分散在各篇的「反例与撤回记录」小节里。

## 未解

- 写 `skip-verify` 的**全部**上游路径（目前只掌握其中一条，见 [03](03-lock-chain.md)）。
- 15 段 DTB 中若干段与具体 SKU 的一一映射（[06](06-dtb.md) 给了部分）。
- UFS / ION 错配是否会导致特定机型的稳定性问题（[05](05-kernel.md)）。

详见 [09-unknowns.md](09-unknowns.md)。
