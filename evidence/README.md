# 证据格式

> 这个仓库的规矩只有一条：**每条关于固件内容的结论，都必须能追到「哪个文件的哪个偏移、用什么命令、看到什么输出」。** 追不到的，就写成"推断"，或者放进 [未解清单](../docs/09-unknowns.md)。

本文给出格式、等级定义、两个真实完整的例子，以及克隆仓库后怎么自己跑一遍。

---

## 1. 一条证据长什么样

```
编号        文件                 偏移 / VA        命令                        输出片段
E-0001 → secondboot-payload.bin  0x2e6ec       xref_str.py 0x6000000 …     adrp/add → 0x6058b8b
```

七个字段，缺一不可：

| 字段 | 要求 | 说明 |
|---|---|---|
| **编号** | `E-XXXX` | 全仓库唯一，文档里引用它 |
| **结论** | 一句话 | 这段取证到底证明了什么 |
| **等级** | 实测 / 反汇编取证 / 推断 / 未解 | 见第 2 节 |
| **文件** | 具体到文件名 | 相对仓库路径，或自备固件包里的文件名。**不许写"bootloader 里"** |
| **偏移** | 十六进制或十进制，标明类型 | 要么是**文件偏移**（对镜像本身），要么是**虚拟地址**（对反汇编视角）。两者要分清，混用是这类分析最常见的错 |
| **命令** | 可原样复制执行 | 必须包含脚本名 + 全部参数，别人照着跑要能看到同一行 |
| **输出片段** | 原样贴，不改写 | 3~10 行足够。**不要意译**，不要"简化为……" |

外加两个可选但强烈建议的字段：

- **我据此得出**：从输出到结论的推理这一步，写清楚。
- **可能的反例**：什么情况下这个结论会不成立。这一栏最值钱，它让别人知道该往哪打。

---

## 2. 证据等级

| 等级 | 判据 | 写进文档时的措辞 |
|---|---|---|
| **实测** | 命令输出直接证明结论，任何人照跑都得同一结果 | "确定"、"实测得到" |
| **反汇编取证** | 从官方无符号二进制反汇编推出行为，逻辑链完整，但没有动态验证 | "依据反汇编，判定为"、"静态分析表明" |
| **推断** | 有间接旁证（字符串、结构布局、命名、版本串）但缺直接证据 | **必须写"推测"**，并且给出验证方法 |
| **未解** | 只有现象没有解释 | 归入 `docs/09-unknowns.md`，写"怎样验证它" |

**最常犯的错**：把"反汇编取证"写成"实测"。反汇编能证明"代码这么写"，证明不了"运行时真这么走"。二者不要混。

---

## 3. 模板

复制下面这段，按你的情况填：

````markdown
### E-XXXX <一句话结论>

- **等级**：实测 / 反汇编取证 / 推断 / 未解
- **文件**：`scratch/xxx.img`（来自官方固件包 `<包名>.tgz`，版本 `<版本号>`）
- **偏移**：
  - 文件偏移 `0x……`（十进制 `……`）
  - 对应 VA `0x……`（若涉及反汇编）
- **命令**：
  ```bash
  python tools/xxx.py scratch/xxx.img --flag VALUE
  ```
- **输出**：
  ```
  <原样贴 3~10 行>
  ```
- **我据此得出**：<一句结论，指明推理链条>
- **可能的反例**：<什么情况下这个结论会不成立>
````

---

## 4. 两个真实例子

下面两个都是从正式分析里抽出来的，可以直接按命令复跑。

---

### E-0001 · `skip-verify` 是一个 keystore 里的 4 字节开关，非零即放行 boot 验签

- **等级**：反汇编取证
- **文件**：`scratch/secondboot-payload.bin`（自 `secondboot.img` 去掉头部后的载荷，见 [tools/unpack_boot.py](../tools/unpack_boot.py)）
- **偏移**：
  - 文件偏移 **`0x2e6ec`** ——key reader 函数体所在位置
  - 字符串 `skip-verify` 的 VA **`0x6058b8b`**
  - `keystore_read` 的地址 **`0x6032320`**
- **命令**：
  ```bash
  python tools/xref_str.py scratch/secondboot-payload.bin 0x6000000 skip-verify
  ```
- **输出**（关键几行，原样摘录）：
  ```asm
  ; —— 取字符串 "skip-verify" 的地址 ——
  adrp    x0, #0x6058000
  add     x0, x0, #0xb8b          ; x0 = 0x6058b8b -> "skip-verify"

  ; —— 调 keystore 读这 4 字节 ——
  ;     x0 = key 名，x1 = 输出缓冲
  bl      keystore_read           ; 0x6032320

  ; —— 读回来的 flag 在栈上，立即分支 ——
  ldr     w1, [x29,#0x3c]         ; w1 = flag（4 字节）
  cbnz    w1, .skip_verify_taken  ; 非零就跳走

  ; ……常规路径：走 BoringSSL 验签……

  .skip_verify_taken:
  mov     w0, #0                  ; return 0 —— 直接判为通过
  b       .epilogue
  ```
- **我据此得出**：
  1. key 名不是硬编在代码里的，而是用 `adrp`+`add` 现算出来的地址 `0x6058b8b`，指向只读段中的 `"skip-verify"` 字符串；
  2. 这个 key 交给 `keystore_read`（`0x6032320`）读取，读回的值只有 **4 字节**（`ldr w1` 是 32 位载入）；
  3. `cbnz w1` 的语义是"非零则跳"，跳去的分支直接 `mov w0,#0` 返回 0 ——在这些函数的约定里，**返回 0 表示校验通过**。
  4. 因此：**`skip-verify` 非零 ⇒ 跳过 boot 验签并宣布通过**。它不是调试参数，是常规控制流上的一个持久开关。
- **可能的反例**：
  - 如果 `return 0` 在该函数里的语义是"成功执行"而非"校验通过"，结论方向就反了。这一点靠调用方对返回值的判断来确认，见 [docs/04-verity.md](../docs/04-verity.md) 的调用图。
  - 如果 `keystore_read` 在未初始化时返回的是"默认放行"而不是 0，那"读不到就是零"的假设不成立。

---

### E-0002 · 内核是 `4.9.27-264133-g960f0b7`，内嵌 IKCONFIG，可解出 125,301 B 配置

- **等级**：实测
- **文件**：`scratch/boot-kernel.bin`（自 `boot.img` 切出的 kernel 段，见 [tools/unpack_boot.py](../tools/unpack_boot.py)）
- **偏移**：
  - Linux 版本串位于文件偏移 **`10551400`**
  - `IKCFG_ST` 魔数位于 **`10599320`**
  - `IKCFG_ED` 魔数位于 **`10627359`**
- **命令**：
  ```bash
  # 1) 确认版本串
  python tools/xref_str.py scratch/boot-kernel.bin 0x0 "Linux version 4.9.27"

  # 2) 从 IKCFG_ST..IKCFG_ED 之间取出 gzip 流并解压
  python tools/extract_ikconfig.py scratch/boot-kernel.bin data/kernel-config.txt

  # 3) 核对解出大小
  wc -c data/kernel-config.txt
  ```
- **输出**（原样摘录）：
  ```
  [xref] "Linux version 4.9.27" @ file offset 10551400 (0xa10d68)
         Linux version 4.9.27-264133-g960f0b7 (soon@Soon6401) (gcc version 4.9 20150123) #1 SMP PREEMPT Wed Nov 14 20:13:18 CST 2018

  [ikcfg] IKCFG_ST @ 10599320 (0xa1bb98)
  [ikcfg] IKCFG_ED @ 10627359 (0xa2291f)
  [ikcfg] compressed payload offset=10599328 length=28031
  [ikcfg] zlib inflate (wbits=31) -> 125301 bytes
  [ikcfg] wrote data/kernel-config.txt

  125301  data/kernel-config.txt
  ```
- **我据此得出**：
  1. 版本串自证：内核建于 **2018-11-14 20:13:18 CST**，编译器 `gcc 4.9 20150123`，构建机 `soon@Soon6401`——说明这是厂商侧一次定版构建，不是 AOSP 通用产物；
  2. `IKCFG_ST`/`IKCFG_ED` 之间夹的是一段 **gzip 流**（`wbits=31` 即带 gzip 头），解压得到 **125,301 字节**的 `.config` 文本，这是可以逐行 `grep` 的一手材料；
  3. 解出来的 `data/kernel-config.txt` 里能直接看到 `CONFIG_MODULES=y` 而 `CONFIG_MODULE_SIG` 缺席。
- **可能的反例**：
  - 如果厂商构建时把 IKCONFIG 裁掉（`CONFIG_IKCONFIG` 关闭），这一段就是空的——那就只能走符号表路线，结论等级要降到"推断"。
  - 不同固件版本的偏移必然不同，**不要拿本仓库的偏移直接套在你的镜像上**；先跑第 1 步确认版本串，再看魔数位置。

---

## 5. 自测：拿到仓库后五分钟内怎么验一遍

```bash
git clone https://github.com/306266563/mi5c-rev-public.git && cd mi5c-rev-public
pip install pyelftools capstone

# 只用仓库里已有的 data/ 就能验：配置文件的字节数
wc -c data/kernel-config.txt          # 期望 125301
grep -c '^CONFIG_MODULES=y' data/kernel-config.txt
grep -c 'CONFIG_MODULE_SIG' data/kernel-config.txt   # 期望没有输出（即 0）

# 有自备固件时，验 E-0002
python tools/extract_ikconfig.py scratch/boot-kernel.bin /tmp/cfg.txt
wc -c /tmp/cfg.txt                    # 期望 125301
diff data/kernel-config.txt /tmp/cfg.txt   # 期望无差异
```

两条都过，说明你手上的固件与本仓库分析的是**同一个版本**。对不上，先别怀疑文档——先确认版本，再按 [CONTRIBUTING.md](../CONTRIBUTING.md) 提 issue。

---

## 6. 引用约定

在 `docs/` 里引用证据时，格式统一为：

```markdown
见 [evidence E-0001](../evidence/README.md)
```

如果某条结论有多份证据支撑，写成 `E-0001 / E-0007`。**不要**只在正文里写地址而不给编号——地址是证据的内容，编号才是索引。

---

## 7. 为什么这么麻烦

因为这套资料最容易被质疑的地方是"你是不是编的"。给出四件套（文件 + 偏移 + 命令 + 输出片段）之后，任何人 5 分钟就能验一遍；给不出来，就只能当故事听。

`docs/` 每篇末尾的「反例与撤回记录」是同一套逻辑的另一面：**承认自己错过，比假装没错更可信。**
