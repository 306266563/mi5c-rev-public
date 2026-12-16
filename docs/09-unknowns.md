# 09 · 未解清单与验证方法

每条写清：**问题 / 当前掌握到哪 / 怎么验证 / 谁在依赖它**。

## 1. 验签链的 5 条缺口（T1471）

| 编号 | 问题 | 当前 | 验证方法 |
|---|---|---|---|
| **T1471-1** | `token_check`(`0x602FD44`) 成功返 `0`，但 unlock handler(`0x6018D68`) 成功分支只认 `-1`；两者对不上 | `0x602FD44` 只有一个 `bl` 调用者（`0x6018D7C`），不是别处重映射 | 从 `0x6018448`/`0x6018520` 的回包侧复核：看 handler 是否把 `w0=0` 当另一个分支（`0x6018DDC` 之后的路径），或 `0x6018D68` 的 `w19` 被另一条路径改写 |
| **T1471-2** | `0x61AB958` + `0x602B1C4(w1=1/2)` 是句柄还是锁？第二参的动作码表 | 至少见过 `w1=1`（`0x6018D84`）与 `0x6018F4C`/`0x60184B8`/`0x60185B4` | 找 `0x602B1C4` 内部对 `w1` 的 `cmp/switch`；看 `0x61AB958` 是否被当结构体读字段 |
| **T1471-3** | `dm-verity` 的 `enforcing`/`logging` 与 `secure-boot` 的极性 | **已结案**：以 §1471.9 新增串表为准，`0x6058826` = `logging`、`0x605882E` = `enforcing`（docs/04 已改） | 看 `FUN_f802a158` 的 `adrp+add` 与 `sel` 逻辑；或真机 `adb shell cat /proc/cmdline` 对 `androidboot.veritymode` |
| **T1471-4** | 工具硬规则入 README | **已结案**：已写入 README 顶部引言（adrp 立即数 / 函数起点掩码 / 字符串切法） | — |
| **T1471-5** | `0x602FA6C` 的 RSA 实现重扫 | 曾误判 `0x6053018` 为验签，实为 LK libc `heap_trace`/`realloc`/`free` 包装（`0x607E6A4`） | 从 `0x602FD44` 的 `bl 0x602FA6C` 进，追 `adrp` 的 ASN.1 解析串（`0x30` 首字节检查） |

## 2. 早期未解项编号（§11）

| # | 问题 | 状态 |
|---|---|---|
| 1 | `swordfish` 是口令还是后门 | **结案**：`fastboot_publish("product","swordfish")`，只是设备代号 |
| 2 | firstboot 是否验签 secondboot | **未解**：firstboot 内嵌 X.509 CA（主题 "keystore"），代码层没找到明确证据 |
| 3 | `skip-verify` 触发条件 | **结案**：eFuse[+0xc] bits[20:16]（soc-id）==0 时置 1 |
| 4 | `amt.bin` 4 MB 填充物用途 | **未解**（疑产测/校准数据） |
| 5 | `res/keys` 的 RSA 公钥指纹 | **已定性**：AOSP 标准 recovery 公钥 C 数组（RSA-2048） |
| 6 | 15 个 DTB 对应哪些硬件版本 | **已统计**：Abies 11 / Banks 4；meri 具体挑 #2/#8/#9/#13 靠面板+触摸+Home 键判 |
| 7 | `banks` 平台是否真实存在 | **已确证存在**（4 个 DTB，10 核） |
| 8 | system 里 4950 个 `unlock` 的分布 | 未细分（SELinux 策略 / 属性） |
| 9 | keystore 物理存储分区在哪 | **未解**（候选 persist / meta；keystore 体现在是内存表，但持久化位置未定） |
| 10 | trustzone 的 token 与 secondboot `token` 键是否同一存储 | **未解**（需真机 dump persist/meta 比对） |

## 3. 值得下一步做的验证

1. **真机 `adb shell`**：`cat /proc/cmdline`（看 verifiedbootstate / veritymode 实际值）、`cat /proc/device-tree/board-ids`（确认 DTB 段）、`mount | grep -E 'system|data'`（看 verity 参数）。
2. **`fastboot getvar all`**：设备出厂一身变量，验证 `stage` / `product` / `var:slot-count` 等。
3. **`data/` 里 `unlock-hits-secondboot.txt`**：直接看 `skip-verify` / `token` / `signature` 的 xref。

## 4. 已登记的「反例与撤回」总表

见各 docs 末尾。「工艺等级」的教训：**同一地址、同一串，两次读法相反时，必须回到汇编看 `cmp` 的立即数与 `b.cond` 的极性，不要靠字符串语义猜。**

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「T1471-1 是别处重映射」 | `0x602FD44` 只有一个调用者 | 固件自身的路径缺口，待回包侧复核 |
| 「`0x6053018` 是 RSA 验签」 | 实为 LK libc `heap_trace` 包装 | 撤回，重扫 `0x602FA6C`（T1471-5） |
