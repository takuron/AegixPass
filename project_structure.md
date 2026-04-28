# AegixPass 项目结构与核心实现

## 1. 项目概述

AegixPass 是一个基于 Rust 编写的确定性密码生成器，能够根据主密码、区分密钥和配置参数，生成高强度且可复现的密码。该项目采用了多种现代加密算法，确保密码生成的安全性和确定性。

## 2. 项目结构

```
AegixPass/
├── .github/
│   └── workflows/
│       └── rust.yml          # GitHub Actions 配置，用于持续集成
├── src/
│   ├── core.rs               # 核心算法实现
│   ├── lib.rs                # 库接口定义
│   └── main.rs               # 命令行程序入口
├── .gitignore                # Git 忽略文件
├── .gitlab-ci.yml            # GitLab CI 配置
├── ALGORITHM.md              # 算法详细设计文档
├── Cargo.toml                # Rust 项目配置和依赖
├── LICENSE                   # 许可证 (LGPL-2.1)
├── README.md                 # 项目说明文档
└── default.json              # 默认配置文件
```

## 3. 核心文件分析

### 3.1 Cargo.toml

项目配置文件，定义了项目的基本信息和依赖项：

**关键信息：**
- 项目名称：aegixpass
- 版本：0.2.0
- 许可证：LGPL-2.1
- 描述：A deterministic password generator

**主要依赖：**
- **加密哈希库**：
  - `blake3`：高性能哈希算法
  - `sha2`：SHA-2 系列哈希算法
  - `sha3`：SHA-3 系列哈希算法
  - `argon2`：内存困难型密钥派生函数
  - `scrypt`：另一种内存困难型密钥派生函数

- **随机数生成**：
  - `rand`：通用随机数生成库
  - `rand_chacha`：ChaCha20 随机数生成器
  - `rand_hc`：HC128 随机数生成器

- **其他依赖**：
  - `serde`：序列化/反序列化框架
  - `serde_json`：JSON 序列化/反序列化
  - `thiserror`：自定义错误类型
  - `clap`：命令行参数解析

### 3.2 src/main.rs

命令行程序入口，负责解析参数、加载配置和调用核心算法：

**主要功能：**
1. **命令行参数解析**：使用 `clap` 库定义和解析命令行参数
   - `-c/--config`：指定配置文件路径
   - `password_source`：主密码（必需）
   - `distinguish_key`：区分密钥（必需）

2. **配置文件加载**：
   - 如果用户指定了配置文件，则使用指定文件
   - 否则，使用可执行文件同目录下的 `default.json`

3. **版本检查**：
   - 解析 JSON 配置文件，检查 `version` 字段
   - 确保只支持版本 1 的配置格式

4. **密码生成**：
   - 调用 `aegixpass_generator` 函数生成密码
   - 处理并输出错误信息

**关键代码结构：**
```rust
fn run() -> Result<String, Box<dyn std::error::Error>> {
    // 1. 解析命令行参数
    let args = CliArgs::parse();
    
    // 2. 确定配置文件路径
    let config_path = ...;
    
    // 3. 读取并解析配置文件
    let json_content = std::fs::read_to_string(&config_path)?;
    let json_value: Value = serde_json::from_str(&json_content)?;
    
    // 4. 检查版本并生成密码
    match json_value.get("version").and_then(|v| v.as_u64()) {
        Some(1) => {
            let preset: Preset = serde_json::from_value(json_value)?;
            let password = aegixpass_generator(&args.password_source, &args.distinguish_key, &preset)?;
            Ok(password)
        }
        // 错误处理...
    }
}
```

### 3.3 src/lib.rs

库接口定义，负责导出核心模块和公共接口：

**主要功能：**
- 声明 `core` 模块
- 重新导出核心项，简化 API 调用：
  - `aegixpass_generator`：核心密码生成函数
  - `AegixPassError`：错误类型
  - `Preset`：配置预设结构体

**关键代码：**
```rust
pub mod core;
pub use crate::core::{aegixpass_generator, AegixPassError, Preset};
```

### 3.4 src/core.rs

核心算法实现，包含了所有密码生成的关键逻辑：

#### 3.4.1 数据结构定义

**枚举类型：**
1. **HashAlgorithm**：哈希算法枚举
   - `Sha256`：SHA-256 哈希算法
   - `Blake3`：Blake3 哈希算法
   - `Sha3_256`：SHA3-256 哈希算法
   - `Argon2id`：Argon2id 密钥派生算法
   - `Scrypt`：Scrypt 密钥派生算法

2. **RngAlgorithm**：随机数生成器算法枚举
   - `ChaCha20`：ChaCha20 随机数生成器
   - `Hc128`：HC128 随机数生成器

3. **ShuffleAlgorithm**：洗牌算法枚举
   - `FisherYates`：Fisher-Yates 洗牌算法

4. **AegixPassError**：自定义错误类型
   - `InputEmpty`：输入为空错误
   - `LengthTooShort`：密码长度过短错误
   - `EmptyCharset`：空字符集错误
   - `PresetParseError`：配置解析错误
   - `TooManyCharsetGroups`：字符集分组过多错误
   - `Argon2Error`：Argon2 处理错误
   - `ScryptError`：Scrypt 处理错误

**结构体：**
- **Preset**：密码生成预设配置
  - `name`：预设名称
  - `version`：版本号
  - `hash_algorithm`：使用的哈希算法
  - `rng_algorithm`：使用的随机数生成器算法
  - `shuffle_algorithm`：使用的洗牌算法
  - `length`：生成密码的长度
  - `platform_id`：平台 ID（用于盐值生成）
  - `charsets`：字符集分组数组

#### 3.4.2 核心函数实现

**1. `aegixpass_generator` 函数**
- **位置**：`src/core.rs:99`
- **功能**：主函数，根据输入和配置生成最终密码
- **参数**：
  - `password_source`：主密码
  - `distinguish_key`：区分密钥
  - `preset`：配置预设
- **返回值**：`Result<String, AegixPassError>`

**执行流程：**
1. **阶段 A：输入验证**
   - 检查主密码和区分密钥是否为空
   - 检查密码长度是否小于字符集分组数量
   - 检查是否有空的字符集分组
   - 检查字符集分组数量是否超过最大支持数量

2. **阶段 B：生成主种子**
   - 调用 `generate_master_seed` 函数生成 32 字节的主种子

3. **阶段 C：保证每个字符集至少出现一次**
   - 将主种子按 4 字节（32 位整数）分割
   - 遍历每个字符集分组，使用对应种子块选择一个字符
   - 将选中的字符添加到最终密码数组

4. **阶段 D：填充密码剩余长度**
   - 使用主种子创建随机数生成器（RNG）
   - 合并所有字符集为一个大字符池
   - 循环填充剩余长度，使用无偏范围随机数从字符池中选择字符

5. **阶段 E：最终整体洗牌**
   - 使用 Fisher-Yates 算法对密码数组进行洗牌
   - 消除保证性字符的位置可预测性

6. **阶段 F：组合并返回**
   - 将字符数组组合成字符串并返回

**2. `generate_master_seed` 函数**
- **位置**：`src/core.rs:180`
- **功能**：根据所有输入信息生成 32 字节的确定性主种子
- **参数**：
  - `password_source`：主密码
  - `distinguish_key`：区分密钥
  - `preset`：配置预设
- **返回值**：`Result<[u8; 32], AegixPassError>`

**执行流程：**
1. **拼接输入数据**：
   - 格式：`"AegixPass_V{version}:{platform_id}:{length}:{password_source}:{distinguish_key}:{charsets_json}"`
   - 确保所有参数（包括字符集顺序）的变化都会影响种子

2. **根据哈希算法类型处理**：
   - **快哈希（Sha256, Blake3, Sha3_256）**：
     - 直接对拼接字符串进行哈希计算
   - **慢哈希（Argon2id, Scrypt）**：
     - 使用 `platform_id` 的 SHA-256 哈希作为盐值
     - 执行内存困难型密钥派生：
       - **Argon2id**：使用参数（内存成本 19 MiB, 迭代次数 2, 并行度 1）
       - **Scrypt**：使用参数（N=2^15, r=8, p=1）

**3. `create_rng_from_seed` 函数**
- **位置**：`src/core.rs:248`
- **功能**：根据主种子和预设算法创建确定性随机数生成器
- **参数**：
  - `seed`：32 字节种子
  - `rng_algorithm`：随机数生成器算法
- **返回值**：`Box<dyn RngCore>`（ trait 对象）

**实现逻辑：**
- 对于 `ChaCha20` 算法：创建 `ChaCha20Rng` 实例
- 对于 `Hc128` 算法：创建 `Hc128Rng` 实例

**4. `secure_random_range_u32` 函数**
- **位置**：`src/core.rs:256`
- **功能**：基于 u32 的无偏范围随机数生成器
- **参数**：
  - `rng`：随机数生成器
  - `max`：最大值（不包含）
- **返回值**：`u32`（范围 [0, max) 内的随机数）

**实现原理（拒绝采样法）：**
1. 计算最大无偏区域 `zone = u32::MAX - (u32::MAX % range)`
2. 循环生成随机数 `v`
3. 如果 `v < zone`，则返回 `v % range`
4. 否则，拒绝该随机数并重新生成

**优势**：
- 避免了简单取模运算带来的偏差
- 确保每个值被选中的概率完全相等

#### 3.4.3 单元测试模块

项目包含了全面的单元测试，位于 `src/core.rs:270` 的 `tests` 模块中：

**测试用例：**
1. **`test_determinism`**：测试确定性
   - 验证相同输入是否生成相同密码

2. **`test_uniqueness`**：测试唯一性
   - 验证不同输入是否生成不同密码

3. **`test_all_charsets_are_used`**：测试字符集使用
   - 验证生成的密码是否包含所有字符集的字符

4. **`test_error_on_length_too_short`**：测试长度过短错误
   - 验证当密码长度小于字符集分组数量时是否返回正确错误

5. **`test_error_on_too_many_groups`**：测试分组过多错误
   - 验证当字符集分组数量超过最大支持数量时是否返回正确错误

6. **`test_determinism_sha3`**：测试 SHA3 算法的确定性
   - 使用 SHA3 算法和 HC128 RNG 进行测试

7. **`test_determinism_argon2id`**：测试 Argon2id 算法的确定性
   - 使用 Argon2id 算法进行测试

8. **`test_determinism_scrypt`**：测试 Scrypt 算法的确定性
   - 使用 Scrypt 算法进行测试

**测试预设：**
- `load_default_preset`：加载使用 SHA256 算法的默认预设
- `load_sha3_preset`：加载使用 SHA3 算法和 HC128 RNG 的预设
- `load_argon2id_preset`：加载使用 Argon2id 算法的预设
- `load_scrypt_preset`：加载使用 Scrypt 算法的预设

## 4. 算法核心流程

根据 `ALGORITHM.md` 文档，AegixPass 的密码生成流程如下。为了更直观地理解，我将为每个阶段提供详细的伪代码实现。

### 核心伪代码：主生成函数

```
FUNCTION aegixpass_generator(password_source, distinguish_key, preset) RETURNS String
    // 阶段 A：输入验证
    CALL validate_inputs(password_source, distinguish_key, preset)
    
    // 阶段 B：生成主种子
    master_seed = CALL generate_master_seed(password_source, distinguish_key, preset)
    
    // 阶段 A 补充验证：检查字符集分组数量限制
    max_groups = LENGTH(master_seed) / 4  // 每个分组需要4字节
    IF LENGTH(preset.charsets) > max_groups THEN
        THROW Error("Too many charset groups")
    END IF
    
    // 阶段 C：保证每个字符集至少出现一次
    final_password_chars = EMPTY ARRAY
    FOR EACH i, charset_group IN preset.charsets WITH INDEX
        start_index = i * 4
        end_index = start_index + 4
        chunk = master_seed[start_index:end_index]  // 4字节
        index_seed = CONVERT_CHUNK_TO_U32_LE(chunk)  // 小端序转换
        char_index = index_seed MOD LENGTH(charset_group)
        selected_char = charset_group[char_index]
        ADD selected_char TO final_password_chars
    END FOR
    
    // 创建 RNG 实例（用于阶段 D 和 E）
    rng = CALL create_rng_from_seed(master_seed, preset.rng_algorithm)
    
    // 阶段 D：填充密码剩余长度
    remaining_len = preset.length - LENGTH(final_password_chars)
    IF remaining_len > 0 THEN
        // 合并所有字符集为一个大字符池
        combined_charset = CONCATENATE ALL preset.charsets
        combined_len = LENGTH(combined_charset)
        
        FOR i FROM 0 TO remaining_len - 1
            // 使用无偏范围随机数选择字符
            j = CALL secure_random_range_u32(rng, combined_len)
            selected_char = combined_charset[j]
            ADD selected_char TO final_password_chars
        END FOR
    END IF
    
    // 阶段 E：最终整体洗牌（Fisher-Yates 算法）
    n = LENGTH(final_password_chars)
    FOR i FROM n-1 DOWN TO 1
        // 生成 [0, i] 范围内的随机索引
        j = CALL secure_random_range_u32(rng, i+1)
        // 交换位置 i 和 j 的字符
        SWAP final_password_chars[i] AND final_password_chars[j]
    END FOR
    
    // 阶段 F：组合并返回结果
    RETURN CONVERT_ARRAY_TO_STRING(final_password_chars)
END FUNCTION
```

### 阶段 A：输入验证

**功能描述**：确保所有输入参数有效，避免生成不安全或无效的密码。

**伪代码实现**：
```
FUNCTION validate_inputs(password_source, distinguish_key, preset)
    // 非空验证
    IF password_source IS EMPTY OR distinguish_key IS EMPTY THEN
        THROW Error("Master password and distinguish key cannot be empty")
    END IF
    
    // 长度验证：确保密码长度至少等于字符集分组数量
    // 因为每个分组至少需要一个字符
    IF preset.length < LENGTH(preset.charsets) THEN
        THROW Error("Password length is too short to include all charset groups")
    END IF
    
    // 字符集验证：确保每个字符集分组都不为空
    FOR EACH charset IN preset.charsets
        IF charset IS EMPTY THEN
            THROW Error("All charset groups must contain at least one character")
        END IF
    END FOR
END FUNCTION
```

**验证逻辑说明**：
1. **非空验证**：主密码和区分密钥是核心输入，不能为空
2. **长度验证**：密码长度必须至少等于字符集分组数量，因为每个分组需要至少一个字符
3. **字符集验证**：空字符集分组会导致索引错误，必须提前检查

### 阶段 B：生成主种子

**功能描述**：根据所有输入参数生成一个 32 字节的确定性主种子，作为后续所有伪随机操作的唯一来源。

**伪代码实现**：
```
FUNCTION generate_master_seed(password_source, distinguish_key, preset) RETURNS [u8; 32]
    // 步骤 1：拼接所有输入参数为固定格式的字符串
    // 格式："AegixPass_V{version}:{platform_id}:{length}:{password_source}:{distinguish_key}:{charsets_json}"
    input_data = FORMAT(
        "AegixPass_V{}:{}:{}:{}:{}:{}",
        preset.version,
        preset.platform_id,
        preset.length,
        password_source,
        distinguish_key,
        TO_JSON_STRING(preset.charsets)
    )
    
    // 步骤 2：根据哈希算法类型处理
    SELECT preset.hash_algorithm
        CASE "sha256"
            // 快哈希：直接对输入数据进行 SHA-256 哈希
            RETURN SHA256_HASH(input_data)
            
        CASE "blake3"
            // 快哈希：直接对输入数据进行 Blake3 哈希
            RETURN BLAKE3_HASH(input_data)
            
        CASE "sha3_256"
            // 快哈希：直接对输入数据进行 SHA3-256 哈希
            RETURN SHA3_256_HASH(input_data)
            
        CASE "argon2id"
            // 慢哈希：内存困难型算法，需要额外的盐值
            // 生成确定性盐值：使用 platform_id 的 SHA-256 哈希
            salt = SHA256_HASH(preset.platform_id)
            
            // 设置 Argon2id 参数
            // m_cost: 内存成本 (19456 KB = 19 MiB)
            // t_cost: 时间成本 (2 次迭代)
            // p_cost: 并行度 (1 个线程)
            argon2_params = {
                m_cost: 19456,
                t_cost: 2,
                p_cost: 1,
                output_len: 32
            }
            
            // 执行 Argon2id 密钥派生
            RETURN ARGON2ID_HASH(input_data, salt, argon2_params)
            
        CASE "scrypt"
            // 慢哈希：另一种内存困难型算法
            // 生成确定性盐值：使用 platform_id 的 SHA-256 哈希
            salt = SHA256_HASH(preset.platform_id)
            
            // 设置 Scrypt 参数
            // N: CPU/内存成本参数 (2^15 = 32768)
            // r: 块大小 (8)
            // p: 并行化参数 (1)
            scrypt_params = {
                N: 32768,
                r: 8,
                p: 1,
                output_len: 32
            }
            
            // 执行 Scrypt 密钥派生
            RETURN SCRYPT_HASH(input_data, salt, scrypt_params)
    END SELECT
END FUNCTION
```

**关键设计说明**：
1. **输入拼接**：所有参数（包括字符集的 JSON 表示）都被拼接到一个字符串中，确保任何参数的变化都会影响最终种子
2. **快哈希 vs 慢哈希**：
   - **快哈希**（SHA256、Blake3、SHA3_256）：计算速度快，适合对性能敏感的场景
   - **慢哈希**（Argon2id、Scrypt）：内存困难型算法，计算成本高，大幅增加暴力破解的难度
3. **确定性盐值**：慢哈希需要盐值，但为了保持确定性，使用 `platform_id` 的哈希作为盐值

### 阶段 C：保证每个字符集至少出现一次

**功能描述**：从每个字符集分组中确定性地选择一个字符，确保最终密码包含所有指定字符集的字符。

**伪代码实现**：
```
FUNCTION select_guaranteed_chars(master_seed, charsets) RETURNS ARRAY OF CHAR
    guaranteed_chars = EMPTY ARRAY
    chunk_size = 4  // 每个字符集分配4字节种子
    
    FOR EACH i, charset IN charsets WITH INDEX
        // 计算当前字符集对应的种子块位置
        start = i * chunk_size
        end = start + chunk_size
        
        // 提取4字节的种子块
        seed_chunk = master_seed[start:end]
        
        // 将4字节转换为32位无符号整数（小端序）
        // 小端序：低字节在前，高字节在后
        index_seed = 
            (seed_chunk[0] << 0) |
            (seed_chunk[1] << 8) |
            (seed_chunk[2] << 16) |
            (seed_chunk[3] << 24)
        
        // 使用取模运算选择字符索引
        // 注意：这里使用简单取模，因为种子本身已经是哈希结果，分布均匀
        charset_len = LENGTH(charset)
        char_index = index_seed MOD charset_len
        
        // 选择并添加字符
        selected_char = charset[char_index]
        ADD selected_char TO guaranteed_chars
    END FOR
    
    RETURN guaranteed_chars
END FUNCTION
```

**实现原理**：
1. **种子分割**：32 字节的主种子被分割为 8 个 4 字节的块（32 ÷ 4 = 8）
2. **字符集数量限制**：由于只有 8 个种子块，字符集分组数量不能超过 8 个
3. **小端序转换**：为了跨平台一致性，使用小端序将 4 字节转换为 32 位整数
4. **索引计算**：使用简单的取模运算从字符集中选择字符

### 阶段 D：填充密码剩余长度

**功能描述**：使用确定性随机数生成器（RNG）从合并的字符池中选择字符，填充密码至指定长度。

**伪代码实现**：
```
// 首先，实现无偏范围随机数生成器（拒绝采样法）
FUNCTION secure_random_range_u32(rng, max) RETURNS u32
    // max 是范围的上限（不包含），返回值范围是 [0, max)
    
    // 计算最大无偏区域
    // 原理：u32::MAX + 1 可能不是 max 的整数倍
    // 简单取模会导致小范围的值被选中的概率更高
    // 拒绝采样法通过只使用无偏区域来避免这个问题
    
    // 计算可以被 max 整除的最大区域
    range = max
    zone = u32::MAX - (u32::MAX % range)
    
    // 循环直到生成一个在无偏区域内的随机数
    LOOP
        // 从 RNG 生成一个 32 位随机数
        v = rng.next_u32()
        
        // 检查是否在无偏区域内
        IF v < zone THEN
            // 在无偏区域内，可以安全地使用取模
            RETURN v % range
        END IF
        // 否则，拒绝这个随机数，重新生成
    END LOOP
END FUNCTION

// 然后，实现填充逻辑
FUNCTION fill_remaining_length(rng, preset, current_length) RETURNS ARRAY OF CHAR
    remaining_chars = EMPTY ARRAY
    remaining_len = preset.length - current_length
    
    IF remaining_len <= 0 THEN
        RETURN remaining_chars
    END IF
    
    // 合并所有字符集为一个大字符池
    combined_charset = ""
    FOR EACH charset IN preset.charsets
        combined_charset = combined_charset + charset
    END FOR
    
    combined_len = LENGTH(combined_charset)
    
    // 循环填充剩余长度
    FOR i FROM 0 TO remaining_len - 1
        // 使用无偏范围随机数选择字符索引
        char_index = CALL secure_random_range_u32(rng, combined_len)
        selected_char = combined_charset[char_index]
        ADD selected_char TO remaining_chars
    END FOR
    
    RETURN remaining_chars
END FUNCTION
```

**关键技术点**：
1. **无偏范围随机数**：
   - 简单取模运算会导致分布偏差
   - 拒绝采样法通过只使用无偏区域来确保每个值被选中的概率完全相等
   - 虽然可能需要多次尝试，但对于密码生成这种小范围选择，性能影响可以忽略

2. **确定性 RNG**：
   - 使用主种子初始化 RNG（如 ChaCha20）
   - RNG 的所有参数（如 nonce）都严格固定，确保跨平台一致性
   - 后续的所有"随机"操作都完全由主种子决定

### 阶段 E：最终整体洗牌

**功能描述**：使用 Fisher-Yates 算法对密码数组进行洗牌，消除阶段 C 中保证性字符的位置可预测性。

**伪代码实现**：
```
// Fisher-Yates 洗牌算法（从后向前遍历）
FUNCTION fisher_yates_shuffle(rng, array)
    n = LENGTH(array)
    
    // 从最后一个元素开始，向前遍历
    FOR i FROM n-1 DOWN TO 1
        // 生成 [0, i] 范围内的随机索引
        // 注意：范围是包含 i 的，所以上限是 i+1
        j = CALL secure_random_range_u32(rng, i+1)
        
        // 交换位置 i 和 j 的元素
        temp = array[i]
        array[i] = array[j]
        array[j] = temp
    END FOR
END FUNCTION
```

**算法优势**：
1. **确定性**：使用相同的 RNG 流，洗牌结果完全确定
2. **无偏**：结合无偏范围随机数，确保每种排列的概率相等
3. **高效**：时间复杂度为 O(n)，空间复杂度为 O(1)
4. **位置不可预测**：阶段 C 中保证性字符的位置被完全打乱

**为什么从后向前遍历？**：
- 从后向前遍历可以确保每个位置的元素都有平等的机会被交换到任何位置
- 如果从前向后遍历，前面的元素会被锁定，导致分布偏差

### 阶段 F：组合并返回

**功能描述**：将字符数组组合成最终的密码字符串。

**伪代码实现**：
```
FUNCTION array_to_string(char_array) RETURNS String
    result = ""
    FOR EACH char IN char_array
        result = result + char
    END FOR
    RETURN result
END FUNCTION
```

### 辅助函数伪代码

#### 创建 RNG 实例
```
FUNCTION create_rng_from_seed(seed, rng_algorithm) RETURNS RNG
    SELECT rng_algorithm
        CASE "chaCha20"
            // 使用 ChaCha20 算法
            // 注意：nonce 固定为 12 字节的全零数组，确保确定性
            RETURN ChaCha20Rng::from_seed(seed)
            
        CASE "hc128"
            // 使用 HC128 算法
            RETURN Hc128Rng::from_seed(seed)
    END SELECT
END FUNCTION
```

#### 哈希函数接口（示意）
```
// SHA-256 哈希
FUNCTION SHA256_HASH(data) RETURNS [u8; 32]
    // 实现：使用 sha2 库的 Sha256 算法
    return Sha256::digest(data.as_bytes())
END FUNCTION

// Blake3 哈希
FUNCTION BLAKE3_HASH(data) RETURNS [u8; 32]
    // 实现：使用 blake3 库
    return blake3::hash(data.as_bytes())
END FUNCTION

// SHA3-256 哈希
FUNCTION SHA3_256_HASH(data) RETURNS [u8; 32]
    // 实现：使用 sha3 库的 Sha3_256 算法
    return Sha3_256::digest(data.as_bytes())
END FUNCTION

// Argon2id 密钥派生
FUNCTION ARGON2ID_HASH(data, salt, params) RETURNS [u8; 32]
    // 实现：使用 argon2 库
    // 创建 Argon2 实例
    argon2 = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_cost, params.t_cost, params.p_cost, Some(params.output_len))
    )
    
    // 执行密钥派生
    output = [0u8; 32]
    argon2.hash_password_into(data.as_bytes(), &salt, &mut output)
    
    return output
END FUNCTION

// Scrypt 密钥派生
FUNCTION SCRYPT_HASH(data, salt, params) RETURNS [u8; 32]
    // 实现：使用 scrypt 库
    // 创建 Scrypt 参数
    scrypt_params = ScryptParams::new(
        log2(params.N),  // log2(N)
        params.r,         // r
        params.p,         // p
        params.output_len // 输出长度
    )
    
    // 执行密钥派生
    output = [0u8; 32]
    scrypt(data.as_bytes(), &salt, &scrypt_params, &mut output)
    
    return output
END FUNCTION
```

### 完整算法流程总结

通过以上伪代码，我们可以看到 AegixPass 的密码生成流程是一个高度结构化、确定性的过程：

1. **输入验证**：确保所有参数有效
2. **主种子生成**：将所有输入转换为一个 32 字节的确定性种子
3. **保证性字符选择**：从每个字符集选择至少一个字符
4. **剩余长度填充**：使用确定性 RNG 填充密码至指定长度
5. **整体洗牌**：消除保证性字符的位置可预测性
6. **结果返回**：组合成最终密码字符串

**核心设计理念**：
- **确定性**：所有"随机"操作都源自主种子，相同输入始终生成相同密码
- **不可逆性**：使用单向哈希函数，无法从密码反推主密码
- **抗碰撞性**：输入的微小变化会导致输出的巨大变化
- **复杂度保证**：确保密码包含所有指定字符集的字符
- **无偏性**：使用拒绝采样法确保随机数分布均匀

这种设计使得 AegixPass 既安全又实用，用户只需要记住一个主密码，就可以为不同服务生成唯一的、高强度的密码。

## 5. 配置文件格式

### 默认配置 (default.json)
```json
{
  "name": "AegixPass - Default",
  "version": 1,
  "hashAlgorithm": "argon2id",
  "rngAlgorithm": "chaCha20",
  "shuffleAlgorithm": "fisherYates",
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

### 配置字段说明
- `name`：预设名称
- `version`：配置文件版本（当前支持 1）
- `hashAlgorithm`：哈希算法，可选值：
  - `sha256`：SHA-256
  - `blake3`：Blake3
  - `sha3_256`：SHA3-256
  - `argon2id`：Argon2id（默认，最安全）
  - `scrypt`：Scrypt
- `rngAlgorithm`：随机数生成器算法，可选值：
  - `chaCha20`：ChaCha20（默认）
  - `hc128`：HC128
- `shuffleAlgorithm`：洗牌算法，固定为 `fisherYates`
- `length`：生成密码的长度
- `platformId`：平台 ID，用于慢哈希的盐值生成
- `charsets`：字符集分组数组，算法确保密码包含每个分组的至少一个字符

## 6. 核心设计特点

### 1. 确定性
- 所有输入参数（包括字符集顺序）的变化都会影响最终密码
- 相同输入始终生成相同密码，无需存储

### 2. 安全性
- **主密码不存储**：主密码仅用于生成过程，从不存储
- **多种加密算法**：支持 SHA256、Blake3、SHA3-256、Argon2id、Scrypt
- **内存困难型算法**：Argon2id 和 Scrypt 增加暴力破解难度
- **无偏随机数**：使用拒绝采样法确保随机数分布均匀
- **确定性 RNG**：ChaCha20 和 HC128 都是加密安全的伪随机数生成器

### 3. 可定制性
- 通过 JSON 配置文件灵活定义：
  - 密码长度
  - 使用的字符集
  - 加密算法
  - 平台 ID

### 4. 复杂度保证
- 算法确保密码包含每个指定字符集的至少一个字符
- 最终洗牌消除位置可预测性

### 5. 跨平台一致性
- 算法设计考虑了跨平台实现的一致性
- RNG 初始化参数严格固定（如 ChaCha20 的 nonce 固定为全零数组）
- 无偏范围生成器使用清晰可移植的 u32 实现

## 7. 依赖库分析

### 加密库
- **blake3**：高性能、并行化的哈希算法，适合快哈希场景
- **sha2**：标准 SHA-2 系列哈希算法，广泛使用且安全
- **sha3**：最新的 SHA-3 标准，提供更高的安全性
- **argon2**：2015 年密码哈希竞赛获胜者，内存困难型算法
- **scrypt**：较早的内存困难型算法，仍广泛使用

### 随机数库
- **rand**：Rust 生态系统中通用的随机数库
- **rand_chacha**：ChaCha20 算法的实现，高性能且加密安全
- **rand_hc**：HC128 算法的实现，另一个加密安全的选择

### 其他库
- **serde**：Rust 标准的序列化/反序列化框架
- **serde_json**：JSON 格式的序列化/反序列化
- **thiserror**：方便地定义自定义错误类型
- **clap**：功能强大的命令行参数解析库

## 8. 错误处理

项目使用 `thiserror` 库定义了全面的错误类型：

### 错误类型说明
1. **`InputEmpty`**：主密码或区分密钥为空
   - 位置：`src/core.rs:61`
   - 提示："Master password (passwordSource) and distinguish key (distinguishKey) cannot be empty."

2. **`LengthTooShort`**：密码长度过短
   - 位置：`src/core.rs:63`
   - 提示："Password length ({0}) is too short to guarantee inclusion of characters from all {1} charset groups."
   - 参数：密码长度，字符集分组数量

3. **`EmptyCharset`**：空字符集
   - 位置：`src/core.rs:65`
   - 提示："All charset groups must contain at least one character."

4. **`PresetParseError`**：配置解析错误
   - 位置：`src/core.rs:67`
   - 提示："Failed to parse the preset JSON: {0}"
   - 参数：错误详情

5. **`TooManyCharsetGroups`**：字符集分组过多
   - 位置：`src/core.rs:69`
   - 提示："The number of charset groups ({0}) is too large; this algorithm supports a maximum of {1} groups."
   - 参数：分组数量，最大支持数量

6. **`Argon2Error`**：Argon2 处理错误
   - 位置：`src/core.rs:71`
   - 提示："Argon2 hashing failed: {0}"
   - 参数：错误详情

7. **`ScryptError`**：Scrypt 处理错误
   - 位置：`src/core.rs:73`
   - 提示："Scrypt hashing failed: {0}"
   - 参数：错误详情

### 错误处理流程
1. **输入验证阶段**：检查输入参数的有效性
2. **配置解析阶段**：检查 JSON 配置的格式和内容
3. **算法执行阶段**：处理加密算法可能的错误
4. **命令行阶段**：输出错误信息并以非零状态码退出

## 9. 代码优化与安全考虑

### 1. 无偏范围随机数生成
- 位置：`src/core.rs:256`
- 方法：使用拒绝采样法避免简单取模的偏差
- 意义：确保字符池中每个字符被选中的概率完全相等

### 2. 内存安全
- 所有字符串操作都使用 Rust 的安全字符串处理
- 数组访问通过边界检查确保安全
- 使用 `Vec` 动态数组管理密码字符

### 3. 错误处理
- 使用 `Result` 类型进行错误传播
- 自定义错误类型提供清晰的错误信息
- 命令行阶段正确处理并输出错误

### 4. 算法参数选择
- **Argon2id 参数**：内存成本 19 MiB，迭代次数 2，并行度 1
  - 平衡安全性和性能，适合交互式场景
- **Scrypt 参数**：N=2^15, r=8, p=1
  - 社区推荐的交互式登录安全基准
- **RNG 选择**：ChaCha20 和 HC128 都是加密安全的伪随机数生成器

### 5. 跨平台一致性
- RNG 初始化参数严格固定
- 无偏范围生成器使用 u32 实现，避免平台差异
- 字符集处理使用 UTF-8 编码，确保一致性

## 10. 测试覆盖

项目包含了全面的单元测试，覆盖以下场景：

### 1. 核心功能测试
- **确定性测试**：验证相同输入生成相同密码
- **唯一性测试**：验证不同输入生成不同密码
- **字符集使用测试**：验证密码包含所有字符集的字符

### 2. 边界条件测试
- **长度过短测试**：验证密码长度小于字符集分组数量时的错误处理
- **分组过多测试**：验证字符集分组数量超过最大支持数量时的错误处理

### 3. 算法覆盖测试
- **SHA256 测试**：使用默认预设测试
- **SHA3 测试**：使用 SHA3 算法和 HC128 RNG 测试
- **Argon2id 测试**：使用 Argon2id 算法测试
- **Scrypt 测试**：使用 Scrypt 算法测试

### 4. 测试策略
- 使用固定预设和输入确保测试可复现
- 覆盖所有支持的哈希算法和 RNG 算法
- 测试错误处理路径
- 验证核心算法的行为

## 11. 使用方法

### 基本使用
```bash
aegixpass <YOUR_MASTER_PASSWORD> <YOUR_DISTINGUISHING_KEY>
```

### 使用自定义配置
```bash
aegixpass --config /path/to/my_preset.json "MySecretPassword123!" "example.com"
```

### 示例
```bash
aegixpass "MySecretPassword123!" "example.com"
```

### 从源码构建
```bash
# 安装 Rust（如果尚未安装）
# 从 rust-lang.org 安装

# 克隆仓库
git clone https://github.com/takuron/AegixPass
cd aegixpass

# 构建项目
cargo build --release

# 运行
./target/release/aegixpass "MySecretPassword123!" "example.com"
```

## 12. 总结

AegixPass 是一个设计精良、安全性高的确定性密码生成器，具有以下特点：

### 技术亮点
1. **多算法支持**：支持多种现代加密哈希算法，包括内存困难型算法
2. **加密安全**：使用加密安全的伪随机数生成器和无偏范围随机数
3. **确定性设计**：相同输入始终生成相同密码，无需存储
4. **复杂度保证**：确保密码包含所有指定字符集的字符
5. **跨平台一致**：算法设计考虑了跨平台实现的一致性

### 架构优势
1. **模块化设计**：核心算法与命令行界面分离，便于维护和扩展
2. **清晰的错误处理**：自定义错误类型提供清晰的错误信息
3. **全面的测试覆盖**：覆盖核心功能、边界条件和多种算法
4. **灵活的配置**：通过 JSON 配置文件实现高度定制

### 安全特性
1. **主密码不存储**：主密码仅用于生成过程，从不持久化
2. **内存困难型算法**：Argon2id 和 Scrypt 增加暴力破解难度
3. **无偏随机数**：使用拒绝采样法确保随机数分布均匀
4. **加密安全 RNG**：ChaCha20 和 HC128 都是加密安全的选择

### 使用场景
- 为不同网站/应用生成唯一密码
- 无需记忆或存储多个复杂密码
- 团队共享密码生成规则（通过相同配置）
- 跨平台密码生成（使用相同算法实现）

AegixPass 提供了一个安全、可靠且可定制的密码生成解决方案，通过现代加密算法确保密码的强度和安全性，同时保持确定性以便于使用。
