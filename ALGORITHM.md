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

## 阶段 B: 生成主种子 (Master Seed)

### V2 算法流程

主种子生成是整个算法的核心，V2 版本采用了"快哈希预处理 + 慢哈希密钥派生"的双层哈希架构。

#### 步骤 1: 快哈希预处理

使用 `fastHashAlgorithm` 对以下两个输入进行预处理：

**1.1 盐值预处理 (平台ID)**
```
fast_hashed_salt = fast_hash(platform_id, fastHashAlgorithm)
```
- 输入：`platform_id` 字符串
- 输出：32 字节哈希值
- 用途：作为慢哈希算法的盐值

**1.2 密码预处理 (主密码)**
```
fast_hashed_password = fast_hash(password_source, fastHashAlgorithm)
fast_hashed_password_hex = hex_encode(fast_hashed_password)
```
- 输入：`password_source` 字符串
- 输出：32 字节哈希值，然后转换为 64 个字符的十六进制字符串
- 用途：替换原始密码，用于组合字符串的拼接

#### 步骤 2: 组合字符串拼接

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

#### 步骤 3: 慢哈希密钥派生

使用 `slowHashAlgorithm` 进行内存困难型密钥派生：

```
master_seed = slow_hash(input_data, fast_hashed_salt, slowHashAlgorithm)
```

- 原文：`input_data`（组合字符串）
- 盐值：`fast_hashed_salt`（快哈希预处理后的盐值）
- 输出：32 字节确定性主种子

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

### 伪代码实现

```
FUNCTION generate_master_seed(password_source, distinguish_key, preset) RETURNS [u8; 32]
    // --- 步骤 1: 快哈希预处理 ---
    
    // 1.1 盐值预处理
    fast_hashed_salt = compute_fast_hash(preset.platform_id, preset.fast_hash_algorithm)
    
    // 1.2 密码预处理
    fast_hashed_password = compute_fast_hash(password_source, preset.fast_hash_algorithm)
    fast_hashed_password_hex = hash_to_hex(fast_hashed_password)
    
    // --- 步骤 2: 组合字符串拼接 ---
    charsets_json = to_json_string(preset.charsets)
    
    input_data = FORMAT(
        "AegixPass_V{}:{}:{}:{}:{}:{}",
        preset.version,
        preset.platform_id,
        preset.length,
        fast_hashed_password_hex,
        distinguish_key,
        charsets_json
    )
    
    // --- 步骤 3: 慢哈希密钥派生 ---
    SELECT preset.slow_hash_algorithm
        CASE "argon2id"
            params = {
                m_cost: 19456,
                t_cost: 2,
                p_cost: 1,
                output_len: 32,
                version: 0x13,
                algorithm: Argon2id
            }
            RETURN argon2id_hash(input_data, fast_hashed_salt, params)
            
        CASE "scrypt"
            params = {
                N: 32768,
                r: 8,
                p: 1,
                output_len: 32
            }
            RETURN scrypt_hash(input_data, fast_hashed_salt, params)
    END SELECT
END FUNCTION

// 快哈希辅助函数
FUNCTION compute_fast_hash(data, algorithm) RETURNS [u8; 32]
    SELECT algorithm
        CASE "sha256"
            RETURN SHA256(data.as_bytes())
        CASE "blake3"
            RETURN BLAKE3(data.as_bytes())
        CASE "sha3_256"
            RETURN SHA3_256(data.as_bytes())
    END SELECT
END FUNCTION

// 哈希值转十六进制字符串
FUNCTION hash_to_hex(hash) RETURNS String
    result = ""
    FOR EACH byte IN hash
        result = result + FORMAT("{:02x}", byte)
    END FOR
    RETURN result
END FUNCTION
```

---

## 完整算法流程

### 总览

AegixPass V2 的密码生成流程分为 6 个阶段：

1. **阶段 A**：输入验证
2. **阶段 B**：生成主种子
3. **阶段 C**：保证每个字符集至少出现一次
4. **阶段 D**：填充密码剩余长度
5. **阶段 E**：最终整体洗牌
6. **阶段 F**：组合并返回

### 核心伪代码

```
FUNCTION aegixpass_generator(password_source, distinguish_key, preset) RETURNS String
    // --- 阶段 A：输入验证 ---
    IF password_source IS EMPTY OR distinguish_key IS EMPTY THEN
        THROW Error("InputEmpty")
    END IF
    
    IF preset.length < LENGTH(preset.charsets) THEN
        THROW Error("LengthTooShort")
    END IF
    
    FOR EACH charset IN preset.charsets
        IF charset IS EMPTY THEN
            THROW Error("EmptyCharset")
        END IF
    END FOR
    
    // --- 阶段 B：生成主种子 ---
    master_seed = CALL generate_master_seed(password_source, distinguish_key, preset)
    
    // --- 阶段 A 补充验证 ---
    max_groups = LENGTH(master_seed) / 4  // 每个分组需要4字节
    IF LENGTH(preset.charsets) > max_groups THEN
        THROW Error("TooManyCharsetGroups")
    END IF
    
    // --- 阶段 C：保证每个字符集至少出现一次 ---
    final_password_chars = EMPTY ARRAY
    CHUNK_SIZE = 4
    
    FOR EACH i, charset_group IN preset.charsets WITH INDEX
        start_index = i * CHUNK_SIZE
        end_index = start_index + CHUNK_SIZE
        chunk = master_seed[start_index:end_index]
        
        // 小端序转换为 u32
        index_seed = u32::from_le_bytes(chunk)
        
        // 使用取模运算选择字符
        char_index = index_seed MOD LENGTH(charset_group)
        selected_char = charset_group[char_index]
        
        ADD selected_char TO final_password_chars
    END FOR
    
    // --- 阶段 D：填充密码剩余长度 ---
    rng = create_rng_from_seed(master_seed, preset.rng_algorithm)
    remaining_len = preset.length - LENGTH(final_password_chars)
    
    IF remaining_len > 0 THEN
        // 合并所有字符集
        combined_charset = CONCATENATE ALL preset.charsets
        
        FOR i FROM 0 TO remaining_len - 1
            // 使用无偏范围随机数选择字符
            j = secure_random_range_u32(rng, LENGTH(combined_charset))
            selected_char = combined_charset[j]
            ADD selected_char TO final_password_chars
        END FOR
    END IF
    
    // --- 阶段 E：最终整体洗牌 (Fisher-Yates) ---
    n = LENGTH(final_password_chars)
    FOR i FROM n-1 DOWN TO 1
        // 生成 [0, i] 范围内的随机索引
        j = secure_random_range_u32(rng, i+1)
        // 交换位置 i 和 j 的字符
        SWAP final_password_chars[i] AND final_password_chars[j]
    END FOR
    
    // --- 阶段 F：组合并返回 ---
    RETURN CONVERT_ARRAY_TO_STRING(final_password_chars)
END FUNCTION
```

### 辅助函数

#### 创建 RNG 实例

```
FUNCTION create_rng_from_seed(seed, rng_algorithm) RETURNS RNG
    SELECT rng_algorithm
        CASE "chaCha20"
            RETURN ChaCha20Rng::from_seed(seed)
        CASE "hc128"
            RETURN Hc128Rng::from_seed(seed)
    END SELECT
END FUNCTION
```

#### 无偏范围随机数生成器

```
FUNCTION secure_random_range_u32(rng, max) RETURNS u32
    range = max
    zone = u32::MAX - (u32::MAX % range)
    
    LOOP
        v = rng.next_u32()
        IF v < zone THEN
            RETURN v % range
        END IF
    END LOOP
END FUNCTION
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

### V2 架构优势

1. **安全性增强**
   - 双层哈希架构：即使慢哈希被破解，攻击者仍无法获得原始密码
   - 快哈希预处理增加了密码的熵密度

2. **灵活性提高**
   - 快哈希和慢哈希可独立选择
   - 支持更多算法组合

3. **一致性保证**
   - 所有输入参数（包括字符集顺序）都会影响最终结果
   - 相同输入始终生成相同密码

---

## 跨平台实现注意事项

### 字节序

- 种子块到 u32 的转换使用 **小端序 (Little Endian)**
- 确保 `u32::from_le_bytes()` 在所有平台上行为一致

### 十六进制编码

- 快哈希结果使用 **小写十六进制** 编码
- 每个字节格式化为 `{:02x}`
- 示例：`5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8`

### JSON 序列化

- 字符集的 JSON 表示必须与 `serde_json` 的输出一致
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
