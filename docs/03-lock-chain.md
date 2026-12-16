# 03 · 解锁链：token / SN / efuse / keystore

> 本机是**小米/松果自研 bootloader**（非高通 XBL/ABL、非 MTK preloader/LK 标准栈）。
> 解锁 = fastboot `flashing unlock <token>` / `oem unlock`。整个链是一个 keystore 里的若干 4 字节键。

## 1. 链条一句话

```
fastboot 命令
  → cmd_unlock (0x6018D68)
      → token_check (0x602FD44)
          → keystore_read("unlock-keystore")  拿公钥
          → base64/PEM 解析 (ASN.1, 首字节 0x30)
          → RSA verify (0x602FA6C)  ← 静态链接 BoringSSL
          → 与设备 SN 比对
      → 成功：keystore_write("signature", token原样256B)
      → 全分支都执行：写全局标志 0x61AB958 = 1
  → 每次启动
      → boot_verifier (0x602E358)
          → is_secure_boot_enabled (0x602FCAC)
          → skip-verify (0x602E6D0)
```

## 2. keystore：内存键值表

- 是**内存**哦，不是分区。启动时由 bootloader 填充。
- 节点挂在全局链表头 `0x619e568`。
- API（secondboot，VA）：

| 地址 | 作用 |
|---|---|
| `0x6032320` | `keystore_read(name, buf, len) -> int`（4 B 读） |
| `0x6032374` | `keystore_len(name) -> u32` |
| `0x6032398` | `keystore_get(name, &data, &len)` |
| `0x60323e8` | `keystore_set(name, val, len)`（新节点挂链表） |
| `0x6031f0c` | 查链表 |

- 键名与字符串 VA：

| 键 | 串 VA | 说明 |
|---|---|---|
| `skip-verify` | `0x6058b8b` | 验签旁路开关 |
| `pubkey-hash` | `0x6058bbe` | 设备公钥 SHA-256（32 B） |
| `oem-keystore` | `0x6058bca` | 数据源全局 `0x61aa250` |
| `unlock-keystore` | `0x6058bd7` | 解锁公钥 |
| `secure-boot` | `0x60588e3` | 3 处调用点（见 §4） |
| `signature` | `0x6075ec3` | token 成功后的落盘键（16 B 写、flush） |
| `token` | `0x6058819` | |
| `soc-rev` / `soc-type` / `soc-id` / `soc-class` | — | 来自 eFuse，见 §5 |

- 其它串：`0x6058be7` `"oem secureboot "`、`0x6058bf7` `"Invalid pubkey hash"`、`0x605b575` `keystore`、`0x606ed77` `KEYSTORE`、`0x606ed89` `KEYSTORE_INNER`、`0x606e6bd` `"%s:%d: Keystore is null"`、`0x606e6d6` `"Verified boot.img with oem keystore success"`、`0x606e703` `"Verification with oem keystore failed."`、`0x606ec74` `"Token RSA keystore length invalid"`。

## 3. `token_check` @ `0x602FD44` 的三态返回（§1471.2 定案）

| 返回 | 含义 | 触发条件 |
|---|---|---|
| `0` | 解锁态成立，已写入 `signature` 并 flush | `secure-boot==0` ∧ RSA 验签通过 ∧ 密钥 == 解出的 hash |
| `-2` | 设备不是这份代码认的「已解锁」态 | `is_secure_boot_enabled()` 非 0（**根本不看 token**） |
| `-3` | 校验失败 | RSA 解密失败 或 字符串比对不等 |

```asm
0x602FD60  bl   #0x602FCAC            ; is_secure_boot_enabled()
0x602FD68  mov  w19, #-2              ; 默认 -2
0x602FD6C  cbnz w20, 0x602FE10        ; 非 0 ⟹ 直接返回 -2（不看 token）
0x602FD70  ... "token"                 ; 0x6058819
0x602FD80  bl   #0x602F670            ; get_key("token", 0) → 密钥材料
0x602FDA4  bl   #0x602FA6C            ; rsa_verify(token, sn_len, buf)
0x602FDB8  ... bl 0x6053540           ; strcmp(密钥, buf)
0x602FDDC  ... "Token Verification Succesfully\n"
0x602FDE4  bl   #0x603276C            ; sysparam 写入口（键名 "signature"）
0x602FDF4  bl   #0x60326D8            ; 写第二段（0x10 字节）
0x602FDF8  bl   #0x6032474            ; flush
```

- `token` 键里存的**不是 token 本身**：`0x602F670("token", 0)` 的结果被当长度/字符串拿去和 RSA 解出来的 0x80 字节缓冲比较 → **token 的明文 = 允许解锁的公钥指纹**。
- 成功路径写 `signature` 键（`0x6075EC3`）16 B 并 flush。
- 持久化三步：`0x603276C`（键名寻位）→ `0x60326D8`（写 16 B）→ `0x6032474`（flush）。

字符串：`Device already : unlocked!`@`0x60688a4`、`Token verification failed`@`0x60688bf`、`Device already : locked!`@`0x60688d9`、`Device efuse secureboot disabled: always unlocked!`@`0x60688f2`、`Token Decryptiton Failed\n`@`0x606ED22`、`Token Verification Succesfully\n`@`0x606ED3C`、`Token Verification Failed\n`@`0x606ED5C`（原文拼写如此）。

### 3.1 `0x6018D68` 是 unlock handler 的分支表（§1471.3）

| `token_check` 返回 | `0x6018D68` 行为 |
|---|---|
| `-1` | 打印 `"Device already : unlocked!"` + 状态行，然后 `fastboot_okay("")` |
| `-2` | `fastboot_fail("Token verification failed")` |
| 其它（含 `0`、`-3`） | **什么都不做，直接返回（无回包）** |

**缺口（T1471-1）**：`0x602FD44` 的成功返回是 `0`，但 `0x6018D68` 的成功分支只认 `-1`。`0x602FD44` 只有一个 `bl` 调用者（`0x6018D7C`），所以不是别处重映射。结论：**这是固件自身的路径缺口**（success 不回 okay），待从 `0x6018448`/`0x6018520` 的回包侧复核。

**`0x61AB958`（T1471-2）**：`0x6018D84` 是 `adrp x0,#0x61AB000; add x0,x0,#0x958; bl 0x602B1C4`，第二参 `w1=1`；`0x6018F4C` / `0x60184B8` / `0x60185B4` 也用不同第二参调它 → **fastboot 子系统内的单例对象或锁，第二参是动作码**（至少 1/2 两值），名字待定。

**`0x6018D04` = `print_unlock_status()`**（`Device unlocked: %s` 的出处）：

```asm
0x6018D10  bl   #0x602FCAC            ; is_secure_boot_enabled()
0x6018D18  cbnz w0, 0x6018D28
0x6018D30  add  x0, x0, #0x890        ; "Device unlocked: %s"
```

`0x606D4A0` = `"false"`、`0x606D4BF` = `"true"`。**注意：`secure-boot` 非 0 时打印 `true`（即「已解锁」），与 `is_secure_boot_enabled` 的返回值反向 —— 两套命名要一起看。**

## 4. `secure-boot` 位：真正的总闸

`0x602FCAC` = `is_secure_boot_enabled()`：

```asm
adrp x0, 0x6058000
mov  w1, #4
add  x0, x0, #0x8e3          ; "secure-boot"
bl   0x6032320               ; sysparam_get_bytes("secure-boot",&v,4)
ldr  w2, [x29,#0x1c]         ; v
add  w0, w2, #1
cmp  w0, #2
beq  skip                    ; v ∈ {0,1} 才继续
```

- 值为 `0` → 返回 **1**（固件眼里「已解锁」= 不验 pubkey）。
- 值为 `1` → 返回 **0**（要验）。
- 非 0/1 的值 → 打印 `0x60688fb` 的串，然后继续按读到的值走。

**注意这里是反的**：`secure-boot == 0` 才「已解锁」（返回 1）。所以解锁状态与这个键是**反向**的，别被名字骗了。

**三处调用点**（§39 / §1471）：

```
secure-boot 读（mov x2,#4）
  值 == 0  → 走完整校验
  值 != 0  → (cbz w0,#0x60048c4) 打印并 b 0x600498c 跳过
```

- `0x60048d0` 调 `0x602e15c` 读设备公钥 hash；`cmp w0,#0x20` 必须等于 32（SHA-256），否则 `Invalid pubkey hash` → `bl 0x6018848` 停机。
- 通过后写 `[x19+0x24]` / `[x19+0x200..0x20c]`。
- 勘误（§1170）：`0x60048D8`=`mov x2,#0`、`0x60048DC`=`mov w3,#1`、`0x6004908`=`tbz w5,#0,0x6004918`。

## 5. `skip-verify` 的真身：eFuse 的 soc-id 字段

**这是全篇最重要的修正**。早期只写「`skip-verify` 非零即放行」，没说清它什么时候被置 1。现在有了：

### 5.1 谁写它（`0x6004440`–`0x6004468`）

```
读 eFuse word @ x19+0xc
  ubfx x0, x1, #0xb,  #3  → soc-rev
  ubfx x0, x1, #0xe,  #2  → soc-type
  ubfx x0, x1, #0x10, #5  → soc-id      ← 关键位
  ubfx x0, x1, #0x15, #3  → soc-class
  各自 keystore_set(name, &栈上值, 4)

0x6004440: ldr w0,[x29,#0xa4]    ; soc-id
           cbnz w0, 0x600446c    ; soc-id != 0 → 不写 skip-verify
           mov w0,#1 ; str w0,[x29,#0xac]
           keystore_set("skip-verify", 1, 4)   ; bl 0x60323e8
```

**判据**：

```
eFuse[+0xc] bits[20:16] == 0   → 写 skip-verify = 1 → 跳过 boot 验签
eFuse[+0xc] bits[20:16] != 0   → 不写（默认 0）      → 走正常 RSA 验签
```

- `soc-id == 0` 代表**未烧 / 样片**（工程机、早期批次）。
- 另有：EL3 且 `0xFFFFFFFC` 读值 == `0x10000`/`0x1000` 时，强制 eFuse word = `0x210000`（bits[20:16] = 1）→ **强制校验**。

### 5.2 谁读它（`0x602E6D0`）

```asm
0x602E6D0   ... 开头 6 条
  ldr  w1, [x29,#0x3c]        ; 读 keystore "skip-verify"
  cbnz w1, #0x602e85c         ; 非 0 → 直接 return 0 放行
```

→ 非 0 直接放过，不验签。

### 5.3 位域表

| 位 | 键 |
|---|---|
| bits[13:11] | `soc-rev` |
| bits[15:14] | `soc-type` |
| bits[20:16] | `soc-id`（0 = 未烧/样片 → 自动 skip-verify） |
| bits[23:21] | `soc-class` |

## 6. `oem lock` / `oem unlock`

- 解锁：`token_check` 成功 → `keystore_write("signature", token原样 256 B)` 并 flush。
- 上锁：擦除 `signature` 键。
- 都不写分区；只改 keystore（内存表 + 其持久化）。
- `lock_state` @ `0x602FCEC`：`0` 执行了上锁 / `-1` 已经是 locked / `-2` secure-boot 键 = 0（efuse 未烧，永远解锁）。

## 7. `skip-verify` 的触发条件（§11 第 3 条）已结案

原列在「悬而未决」里的「`skip-verify` 的触发条件？」现在答案固定：**只看 eFuse[+0xc] bits[20:16]（soc-id）是否为 0**。没有别的触发条件（没有 fastboot 开关、没有环境变量、没有工厂模式 flag）。

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「`skip-verify` 是调试用的临时开关（fastboot 参数或环境变量）」 | 它由 `keystore_read` 正常读取、落栈后立即分支，是一条约定的控制流 | **keystore 中持久 4 字节 flag** |
| 「`skip-verify` 非零即直接放行」——没说触发条件 | 缺「谁来置 1」那段 | 置 1 的条件是 **eFuse soc-id == 0** |
| 「`secure-boot` 非 0 → 跳过验签」 | 早期把极性读反了 | **`secure-boot == 0` = 已解锁（返回 1 = 不验 pubkey）**；非 0 才验 |
| 「解锁状态存在 misc 分区」 | 没找到 keystore 的真实位置 | keystore 是**内存键值表**，启动时由 bootloader 填充 |
