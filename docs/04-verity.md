# 04 · 验签链：`boot_verifier`、`skip-verify`、`pubkey-hash`

## 1. 调用顺序

```
启动
  └─ boot_verifier (0x602E358, 888 B)
       ├─ is_secure_boot_enabled (0x602FCAC)
       │      secure-boot 键 == 0 → 返回 1（= "已解锁"）
       │      非 0 → 返回 0
       ├─ 读 "skip-verify"（0x602E6D0）
       │      非 0 → return 0（放行）
       │      为 0 → 继续验签
       ├─ 读 "pubkey-hash"（SHA-256，32 B）
       │      长度 != 0x20 → 打印 "Invalid pubkey hash" 并停机
       ├─ 解 signature 容器（ASN.1：sha256WithRSA）
       ├─ RSA verify（0x602FA6C）   ← 静态链接 BoringSSL
       └─ 成功 → 写 androidboot.verifiedbootstate = green
          失败 → orange / 报错
```

## 2. `boot_verifier` @ `0x602E358`

888 B，是 secondboot 的核心验签入口。

```asm
0x602E358  stp  x29, x30, [sp, #-0x440]!
0x602E36C  mov  w21, w0
0x602E370  bl   #0x602FCAC           ; is_secure_boot_enabled()
0x602E374  and  w0, w0, #0xff
0x602E378  mov  w19, #0
0x602E37C  cbnz w0, 0x602E6B8        ; ★ 非 0 ⟹ 直接返回 0（不校验！）
0x602E380  mov  w0, w21
0x602E384  bl   #0x602E2DC           ; 后续校验
...
0x602E6B8  mov  w0, w19
0x602E6BC  ldr  x23, [sp, #0x30]
```

- **`is_secure_boot_enabled()` 返回非 0（= 已解锁）时**：跳 `0x602E6B8` 直接返回 0，整个 boot.img 验签被跳过。
- 校验不是「被绕过」，而是被 **`secure-boot` 这一个开关整个跳过**。

对应字符串（secondboot 内）：

| 串 | 说明 |
|---|---|
| `ERROR: Boot Invalid: RSA KEY is N…` | — |
| `boot_verifier: Signature length exceeds size signature buffer` | — |
| `boot_verifier: Error while reading signature length.` | — |
| `Verified boot.img with oem keystore success` | `0x606e6d6` |
| `Verification with oem keystore failed.` | `0x606e703` |
| `Invalid pubkey hash` | `0x6058bf7` |
| `oem secureboot ` | `0x6058be7` |

**待办 T1471-5**：`0x602FA6C` 的 RSA 实现要重扫一遍（本轮曾把 `0x6053018` 段当成验签函数，实为 LK libc 的 `heap_trace`/`realloc`/`free` 包装，已撤回）。

## 3. 两道门

1. **`skip-verify`（keystore 键）**：`0x602E6D0` 开头 `ldr w1,[x29,#0x3c]; cbnz w1,#0x602e85c` 非 0 → return 0 直接放行。
2. **`secure-boot == 0`**：`is_secure_boot_enabled` 返回 1（已解锁）时，`boot_verifier` 直接不校验。

两个门有先后；`skip-verify` 是更直接的那个。它的值由 eFuse soc-id 决定（见 [03-lock-chain.md](03-lock-chain.md) §5）。

## 4. `pubkey-hash` 校验

```
0x60048d0: bl 0x602e15c            ; 读设备 pubkey hash
         cmp w0, #0x20             ; 必须 = 32（SHA-256）
         b.ne → "Invalid pubkey hash" → bl 0x6018848 (停机)
         [x19+0x24] / [x19+0x200..0x20c] ← 写入
```

- 长度必须是 32 字节，否则直接停机。
- `oem-keystore` 与 `unlock-keystore` 是两个独立键：前者给 boot 验签，后者给 token 解锁。

## 5. `verifiedbootstate` 与 `veritymode` 只有两值

`FUN_f802a158`（secondboot，1328 B）把状态写进 bootargs：

```
androidboot.verifiedbootstate=%s      →  "green" (0x605A2F7) / "orange" (0x605881F)
androidboot.veritymode=%s             →  "logging" (0x6058826) / "enforcing" (0x605882E)
```

- **`verifiedbootstate` 只有 `green` / `orange` 两个值**，由 `secure-boot` 一位决定。
- **`dm-verity` 模式只有 `enforcing` / `logging`**（注意表里地址与串的对应见下表）。
- **没有 yellow / red**（标准 Android 有四态，本机代码只有两个串）。

| 串地址 | 内容 |
|---|---|
| `0x605A2F7` | `green` |
| `0x605881F` | `orange` |
| `0x605882E` | `enforcing` |
| `0x6058826` | `logging` |
| `0x6058AA2` | ` androidboot.verifiedbootstate=%s` |
| `0x6058AC4` | `ERROR: Can't append verifiedbootstate to /chosen/bootargs\n` |
| `0x6058807` | ` androidboot.veritymode=%s` |
| `0x605882a` | `block2`（原串 `%sblock2=%u`） |
| `0x6058836` | `block3`（原串 `%sblock3=%u`） |

读法以 §1471.9 新增串表为准：`0x6058826` = `logging`、`0x605882E` = `enforcing`。

## 6. 与 system 分区的 dm-verity 的关系

- fstab（abies）：`/system ext4 ro,barrier=1,discard wait,verify` → **有 dm-verity**。
- fstab（banks）：`/system ext4 ro,barrier=1,discard wait` → **没有 verify**。
- 因此同一位在不同板型上可能表现不同；`enforcing` / `logging` 是内核侧参数。

## 7. 验证方法

```
python tools/xref_str.py out/secondboot/secondboot-payload.bin 0x6000000 skip-verify
# → 命中 0x602e6ec(adrp)/0x602e6f4(add)，另一处 0x6004458
```

或直接看 `data/unlock-hits-secondboot.txt` 里 `skip-verify` 一条。

---

## 反例与撤回记录

| 原结论 | 为什么错 | 现结论 |
|---|---|---|
| 「`boot_verifier` 在 `secure-boot` 非 0 时**执行**验签」 | 极性读反 | 非 0 时 **跳过**（直接 return 0） |
| 「`verifiedbootstate` 可以有 green/orange/yellow/red 四态」 | 标准 Android 有四态，但本机代码只有两个串 | 只有 `green` / `orange` |
| 「dm-verity 有 enforcing/logging 之外的模式」 | 同上 | 只有 `enforcing` / `logging` |
| 「`pubkey-hash` 校验只看长度不看内容」 | 长度之外还要与 `oem-keystore` 比对 | 长度必须是 0x20，且要匹配 |
| 「`0x6053018` 段是 RSA 验签实现」 | 实为 LK libc 的 `heap_trace`/`realloc`/`free` 包装（`0x607E6A4` = `'heap trace is now %s\n'` 自证） | 已撤回，T1471-5 待重扫 |
