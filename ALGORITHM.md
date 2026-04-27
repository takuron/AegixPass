# AegixPass 算法核心设计 (V2)

## 数据结构 (V2)

### 预设 JSON 结构

V2 版本的预设 JSON 结构如下：

```json
{
  "name": "AegixPass - Default",
  "version": 2,
  "fastHashAlgorithm": "sha256",
  "slowHashAlgorithm": "argon2id",
  "rngAlgorithm": "chaCha20",
  "length": 16,
  "platformId": "aegixpass.takuron.com",
  "charsets": [
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "!@#$%^&*_+-="
  ]
}
```

### 字段说明

| 字段 | 类型 | 说明 |
|------|------|------|
| `name` | string | 预设名称 |
| `version` | number | 算法版本号，V2 固定为 `2` |
| `fastHashAlgorithm` | string | 快哈希算法 |
| `slowHashAlgorithm` | string | 慢哈希算法 |
| `rngAlgorithm` | string | 确定性随机数生成器算法 |
| `length` | number | 密码总长度 |
| `platformId` | string | 平台ID，作为盐值使用 |
| `charsets` | string[] | 字符集分组数组 |

### charsets 字段详解

**意义：**
- `charsets` 是一个字符串数组，每个字符串代表一个字符集分组
- 算法保证最终密码从**每个字符集分组中至少选择一个字符**
- 这样可以确保生成的密码满足指定的复杂度要求（如必须包含数字、小写字母、大写字母、特殊字符等）

**示例：**
```json
"charsets": [
  "0123456789",                    // 分组1：数字
  "abcdefghijklmnopqrstuvwxyz",    // 分组2：小写字母
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",    // 分组3：大写字母
  "!@#$%^&*_+-="                    // 分组4：特殊字符
]
```

在这个示例中，最终密码将至少包含：
- 1 个数字（来自分组1）
- 1 个小写字母（来自分组2）
- 1 个大写字母（来自分组3）
- 1 个特殊字符（来自分组4）

### charsets_json 说明

**意义：**
- `charsets_json` 是 `charsets` 数组的 **JSON 字符串表示**
- 用于组合字符串拼接时的输入，确保字符集的顺序和内容变化都会影响最终密码

**输出方法：**
- 使用标准 JSON 序列化方法（如 serde_json::to_string）
- 格式为 JSON 字符串数组

**示例：**
- 原始 `charsets`：
  ```json
  ["0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "!@#$%^&*_+-="]
  ```

- `charsets_json`（字符串表示）：
  ```
  ["0123456789","abcdefghijklmnopqrstuvwxyz","ABCDEFGHIJKLMNOPQRSTUVWXYZ","!@#$%^&*_+-="]
  ```

### 算法枚举值

**快哈希算法 (fastHashAlgorithm)：**
| 值 | 说明 |
|------|------|
| `sha256` | SHA-256 哈希算法 |
| `blake3` | Blake3 哈希算法 |
| `sha3_256` | SHA3-256 哈希算法 |

**慢哈希算法 (slowHashAlgorithm)：**
| 值 | 说明 |
|------|------|
| `argon2id` | Argon2id 内存困难型密钥派生算法 |
| `scrypt` | Scrypt 内存困难型密钥派生算法 |

**随机数生成器算法 (rngAlgorithm)：**
| 值 | 说明 |
|------|------|
| `chaCha20` | ChaCha20 确定性随机数生成器 |
| `hc128` | HC128 确定性随机数生成器 |

### 与 V1 的主要变更点

1. **新增 `fastHashAlgorithm`**
   - 用于快速处理输入数据的哈希算法
   - 可选值：`sha256`, `blake3`, `sha3_256`

2. **新增 `slowHashAlgorithm`**
   - 用于密钥派生的内存困难型哈希算法
   - 可选值：`argon2id`, `scrypt`

3. **移除 `hashAlgorithm`**
   - 原有的单一哈希算法字段已拆分为 `fastHashAlgorithm` 和 `slowHashAlgorithm`

4. **移除 `shuffleAlgorithm`**
   - 洗牌算法不再作为配置选项暴露
   - Fisher-Yates 洗牌算法仍在内部使用，但对用户透明

---

## 完整算法流程

### 总览

AegixPass V2 的密码生成流程分为 6 个阶段：

```mermaid
flowchart TD
    A[阶段 A: 输入验证] --> B[阶段 B: 生成主种子]
    B --> C[阶段 C: 保证每个字符集至少出现一次]
    C --> D[阶段 D: 填充密码剩余长度]
    D --> E[阶段 E: 最终整体洗牌]
    E --> F[阶段 F: 组合并返回]
```

### 阶段 A: 输入验证

```mermaid
flowchart TD
    Start([开始]) --> Check1{主密码或区分密钥为空?}
    Check1 -->|是| Error1[抛出 InputEmpty 错误]
    Check1 -->|否| Check2{密码长度 < 字符集分组数?}
    Check2 -->|是| Error2[抛出 LengthTooShort 错误]
    Check2 -->|否| Check3{任字符集分组为空?}
    Check3 -->|是| Error3[抛出 EmptyCharset 错误]
    Check3 -->|否| End([验证通过])
    
    style Error1 fill:#ffcccc,stroke:#ff0000
    style Error2 fill:#ffcccc,stroke:#ff0000
    style Error3 fill:#ffcccc,stroke:#ff0000
```

**验证内容：**
1. 主密码 (`password_source`) 和区分密钥 (`distinguish_key`) 不能为空
2. 密码长度 (`length`) 必须大于等于字符集分组数量（每个分组至少一个字符）
3. 每个字符集分组不能是空字符串

---

## 阶段 B: 生成主种子 (Master Seed)

### V2 算法流程

主种子生成是整个算法的核心，V2 版本采用了"快哈希预处理 + 慢哈希密钥派生"的双层哈希架构。

```mermaid
flowchart TD
    Start([开始]) --> Step1[步骤 1: 快哈希预处理]
    
    Step1 --> Step1a[1.1 盐值预处理]
    Step1 --> Step1b[1.2 密码预处理]
    
    Step1a --> SaltHash[platform_id --> fastHashAlgorithm --> fast_hashed_salt (32字节)]
    Step1b --> PwdHash[password_source --> fastHashAlgorithm --> fast_hashed_password (32字节)]
    PwdHash --> PwdHex[转换为十六进制字符串 --> fast_hashed_password_hex (64字符)]
    
    SaltHash --> Step2[步骤 2: 组合字符串拼接]
    PwdHex --> Step2
    
    Step2 --> Format[按格式拼接: AegixPass_V{version}:{platform_id}:{length}:{fast_hashed_password_hex}:{distinguish_key}:{charsets_json}]
    Format --> InputData[生成 input_data]
    
    InputData --> Step3[步骤 3: 慢哈希密钥派生]
    
    Step3 --> AlgoSelect{选择慢哈希算法}
    
    AlgoSelect -->|argon2id| Argon2[使用 Argon2id 算法]
    AlgoSelect -->|scrypt| Scrypt[使用 Scrypt 算法]
    
    Argon2 --> Argon2Params[参数: m_cost=19456, t_cost=2, p_cost=1]
    Argon2Params --> Argon2Hash[原文: input_data, 盐值: fast_hashed_salt]
    Argon2Hash --> Seed1[生成 master_seed (32字节)]
    
    Scrypt --> ScryptParams[参数: N=32768, r=8, p=1]
    ScryptParams --> ScryptHash[原文: input_data, 盐值: fast_hashed_salt]
    ScryptHash --> Seed2[生成 master_seed (32字节)]
    
    Seed1 --> End([返回 master_seed])
    Seed2 --> End
```

### 步骤 1: 快哈希预处理

使用 `fastHashAlgorithm` 对以下两个输入进行预处理：

**1.1 盐值预处理 (平台ID)**
- 输入：`platform_id` 字符串
- 处理：使用快哈希算法计算哈希
- 输出：32 字节哈希值 (`fast_hashed_salt`)
- 用途：作为慢哈希算法的盐值

**1.2 密码预处理 (主密码)**
- 输入：`password_source` 字符串
- 处理：使用快哈希算法计算哈希，然后转换为十六进制字符串
- 输出：64 个字符的十六进制字符串 (`fast_hashed_password_hex`)
- 用途：替换原始密码，用于组合字符串的拼接

### 步骤 2: 组合字符串拼接

按照固定格式拼接所有输入参数：

```
input_data = "AegixPass_V{version}:{platform_id}:{length}:{fast_hashed_password_hex}:{distinguish_key}:{charsets_json}"
```

**拼接格式详解：**

| 位置 | 内容 | 说明 |
|------|------|------|
| 1 | `AegixPass_V{version}` | 版本前缀，如 `AegixPass_V2` |
| 2 | `{platform_id}` | 原始平台ID |
| 3 | `{length}` | 密码长度 |
| 4 | `{fast_hashed_password_hex}` | **快哈希后的密码（十六进制）** |
| 5 | `{distinguish_key}` | 区分密钥 |
| 6 | `{charsets_json}` | 字符集的 JSON 字符串表示 |

**与 V1 的关键区别：**
- V1 使用原始密码 `password_source` 直接拼接
- V2 使用 `fast_hashed_password_hex`（快哈希后的密码的十六进制表示）

**示例：**
```
input_data = "AegixPass_V2:aegixpass.takuron.com:16:5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8:example.com:[\"0123456789\",\"abcdefghijklmnopqrstuvwxyz\",\"ABCDEFGHIJKLMNOPQRSTUVWXYZ\",\"!@#$%^&*_+-=\"]"
```

### 步骤 3: 慢哈希密钥派生

使用 `slowHashAlgorithm` 进行内存困难型密钥派生：

- **原文**：`input_data`（组合字符串）
- **盐值**：`fast_hashed_salt`（快哈希预处理后的盐值）
- **输出**：32 字节确定性主种子 (`master_seed`)

### 慢哈希算法参数

#### Argon2id 参数

当 `slowHashAlgorithm` 为 `argon2id` 时，使用以下参数：

| 参数 | 值 | 说明 |
|------|-----|------|
| `m_cost` | 19456 | 内存成本 (19456 KB = 19 MiB) |
| `t_cost` | 2 | 时间成本 (迭代次数) |
| `p_cost` | 1 | 并行度 (线程数) |
| `output_len` | 32 | 输出长度 (字节) |
| `version` | 0x13 | 版本号 (V1.3) |
| `algorithm` | Argon2id | 算法类型 |

这些参数平衡了安全性和性能，适合交互式密码生成场景。

#### Scrypt 参数

当 `slowHashAlgorithm` 为 `scrypt` 时，使用以下参数：

| 参数 | 值 | 说明 |
|------|-----|------|
| `N` | 32768 | CPU/内存成本参数 (2^15) |
| `r` | 8 | 块大小 |
| `p` | 1 | 并行化参数 |
| `output_len` | 32 | 输出长度 (字节) |

这些参数是社区推荐的交互式登录安全基准。

---

## 阶段 C: 保证每个字符集至少出现一次

```mermaid
flowchart TD
    Start([开始]) --> RNG[从 master_seed 创建 RNG 实例]
    RNG --> Init[初始化 final_password_chars 数组]
    Init --> Loop[遍历每个字符集分组]
    
    Loop --> Random[使用无偏范围随机数选择字符索引]
    Random --> Select[从字符集分组选择字符]
    Select --> Add[添加到 final_password_chars]
    Add --> More{还有更多分组?}
    More -->|是| Loop
    More -->|否| End([完成])
```

**流程说明：**

1. **提前创建 RNG**：在阶段 C 开始前，使用 `master_seed` 和 `rng_algorithm` 创建确定性随机数生成器（RNG）
   - 这样可以在阶段 C、D、E 中共享同一个 RNG 实例

2. **字符选择（使用 RNG）**：
   - 遍历每个字符集分组
   - 使用**无偏范围随机数**（拒绝采样法）从字符集分组中选择一个字符索引
   - 从字符集分组中选择对应字符并添加到 `final_password_chars` 数组

3. **结果**：
   - `final_password_chars` 数组包含从每个字符集分组选择的保证性字符
   - 数组长度等于字符集分组数量
   - **不再有字符集分组数量限制**（之前为 8 个）

---

## 阶段 D: 填充密码剩余长度

```mermaid
flowchart TD
    Start([开始]) --> Remaining[计算剩余长度: remaining_len = length - len(final_password_chars)]
    Remaining --> Check{remaining_len > 0?}
    Check -->|否| End([完成])
    Check -->|是| Combine[合并所有字符集为一个大字符池]
    Combine --> FillLoop[循环 remaining_len 次]
    FillLoop --> Random[使用无偏范围随机数选择字符]
    Random --> Add[添加到 final_password_chars]
    Add --> More{还有剩余?}
    More -->|是| FillLoop
    More -->|否| End
```

**流程说明：**

1. **计算剩余长度**：
   - `remaining_len = preset.length - final_password_chars.len()`
   - 需要填充的字符数量

2. **合并字符集**：
   - 将所有字符集分组合并为一个大字符池
   - 例如：`"0123456789" + "abcdef..." + "ABCDEF..." + "!@#$%..."`

3. **填充循环**：
   - 循环 `remaining_len` 次
   - 每次使用**无偏范围随机数**从字符池中选择一个字符
   - 添加到 `final_password_chars` 数组
   - **注意**：RNG 实例已在阶段 C 之前创建，这里直接复用

**无偏范围随机数原理（拒绝采样法）：**

```mermaid
flowchart TD
    Start([开始]) --> Range[range = max]
    Range --> Zone[zone = u32::MAX - (u32::MAX % range)]
    Zone --> Loop[循环]
    Loop --> Gen[生成随机数 v]
    Gen --> Check{v < zone?}
    Check -->|否| Loop
    Check -->|是| Return[返回 v % range]
    Return --> End([结束])
```

- 简单取模运算会导致分布偏差
- 拒绝采样法通过只使用无偏区域来确保每个值被选中的概率完全相等

---

## 阶段 E: 最终整体洗牌

```mermaid
flowchart TD
    Start([开始]) --> N[n = len(final_password_chars)]
    N --> Loop[i 从 n-1 递减到 1]
    Loop --> Random[生成 [0, i] 范围内的随机索引 j]
    Random --> Swap[交换 final_password_chars[i] 和 final_password_chars[j]]
    Swap --> More{i > 1?}
    More -->|是| Loop
    More -->|否| End([完成])
```

**算法：Fisher-Yates 洗牌（从后向前遍历）**

**流程说明：**

1. **从后向前遍历**：
   - 从最后一个元素开始，向前遍历到第二个元素
   - 确保每个位置的元素都有平等的机会被交换到任何位置

2. **随机索引选择**：
   - 对于位置 i，生成 [0, i] 范围内的随机索引 j
   - 使用无偏范围随机数确保公平性

3. **交换元素**：
   - 交换位置 i 和 j 的元素

**目的**：
- 消除阶段 C 中保证性字符的位置可预测性
- 确保最终密码中字符的位置完全随机

---

## 阶段 F: 组合并返回

```mermaid
flowchart TD
    Start([开始]) --> Combine[将 final_password_chars 数组组合为字符串]
    Combine --> Return[返回最终密码字符串]
    Return --> End([结束])
```

---

## 完整流程总结

```mermaid
flowchart TB
    subgraph 输入
        PWD[password_source]
        DK[distinguish_key]
        PRESET[preset]
    end
    
    subgraph 阶段 A: 输入验证
        A[验证输入有效性]
    end
    
    subgraph 阶段 B: 生成主种子
        B1[快哈希预处理]
        B2[组合字符串拼接]
        B3[慢哈希密钥派生]
    end
    
    subgraph 阶段 C: 保证字符
        RNG[创建 RNG 实例]
        C[从每个字符集选择一个字符]
    end
    
    subgraph 阶段 D: 填充长度
        D[使用 RNG 填充剩余长度]
    end
    
    subgraph 阶段 E: 洗牌
        E[Fisher-Yates 洗牌]
    end
    
    subgraph 阶段 F: 返回
        F[组合为字符串并返回]
    end
    
    PWD --> A
    DK --> A
    PRESET --> A
    
    A --> B1
    B1 --> B2
    B2 --> B3
    
    B3 --> RNG
    RNG --> C
    C --> D
    D --> E
    E --> F
```

---

## V1 与 V2 对比

| 特性 | V1 | V2 |
|------|-----|-----|
| 版本号 | 1 | 2 |
| 哈希算法 | 单一 `hashAlgorithm` | 分离为 `fastHashAlgorithm` + `slowHashAlgorithm` |
| 洗牌算法 | 可配置 `shuffleAlgorithm` | 内部固定使用，不暴露配置 |
| 主密码处理 | 直接使用原始密码拼接 | 先快哈希再十六进制编码 |
| 盐值处理 | platform_id 的 SHA-256 哈希 | platform_id 的快哈希结果 |
| 架构 | 单层哈希 | 双层哈希（快哈希预处理 + 慢哈希密钥派生） |
| **字符抽取方式** | 使用哈希值的4字节块保底抽取（小端序转换） | **直接使用RNG随机抽取所有字符** |
| **字符集数量限制** | 最多8个分组（32字节种子 ÷ 4字节/块） | **无限制**（只要密码长度足够） |
| **RNG创建时机** | 阶段D（填充长度）时创建 | **阶段C（保证字符）之前创建** |

### V2 架构优势

1. **安全性增强**
   - 双层哈希架构：即使慢哈希被破解，攻击者仍无法获得原始密码
   - 快哈希预处理增加了密码的熵密度
   - **所有字符均通过RNG随机抽取**：不再依赖哈希值的固定区块，提高了随机性

2. **灵活性提高**
   - 快哈希和慢哈希可独立选择
   - 支持更多算法组合
   - **字符集分组数量无限制**：不再受8个分组的限制

3. **一致性保证**
   - 所有输入参数（包括字符集顺序）都会影响最终结果
   - 相同输入始终生成相同密码
   - **统一的RNG流**：阶段C、D、E共享同一个RNG实例，确保确定性

---

## 跨平台实现注意事项

### 十六进制编码

- 快哈希结果使用 **小写十六进制** 编码
- 每个字节格式化为 `{:02x}`
- 示例：`5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8`

### JSON 序列化

- 字符集的 JSON 表示必须与标准 JSON 序列化输出一致
- 注意字符串中的特殊字符转义

### RNG 初始化

- ChaCha20 和 HC128 的 `from_seed()` 方法必须使用标准实现
- 确保 nonce 和其他参数固定（不引入随机性）

### 字符处理

- 所有字符串操作使用 UTF-8 编码
- 字符索引基于 Unicode 标量值

---

## 安全特性总结

### 确定性

- 所有"随机"操作都源自 32 字节主种子
- 相同输入始终生成相同密码
- 无需存储任何密码数据

### 不可逆性

- 使用单向哈希函数（SHA256、Blake3、SHA3）
- 使用内存困难型密钥派生函数（Argon2id、Scrypt）
- 无法从最终密码反推主密码或任何输入参数

### 抗碰撞性

- 任何输入参数的微小变化都会导致完全不同的输出
- 快哈希预处理进一步增强了这一特性

### 内存困难型保护

- Argon2id 和 Scrypt 需要大量内存计算
- 大幅增加暴力破解的硬件成本
- 有效对抗 ASIC/FPGA 加速攻击

### 无偏性

- 使用拒绝采样法生成范围随机数
- 确保每个字符被选中的概率完全相等
- 消除简单取模运算带来的分布偏差
