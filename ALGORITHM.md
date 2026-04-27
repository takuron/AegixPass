# AegixPass 算法核心设计 (V2)

> **注意**: 本文档描述 V2 版本的数据结构格式。算法的具体实现细节待补充。

## 数据结构变更 (V2)

### 预设 JSON 结构

V2 版本的预设 JSON 结构变更如下：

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

### 主要变更点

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

## TODO: 算法实现细节待补充

以下内容需要在实现算法后补充：

### [待补充] 阶段 B: 生成主种子 (Master Seed)

快哈希算法和慢哈希算法如何配合使用？

- 快哈希的输入数据是什么？
- 慢哈希的输入是什么？是快哈希的结果还是原始数据？
- 盐值如何生成？
- 具体的哈希参数（内存、迭代次数等）是什么？

### [待补充] 完整算法流程

- 输入数据的拼接格式
- 各阶段的详细步骤
- 跨平台实现的注意事项

---

## V1 与 V2 对比

| 特性 | V1 | V2 |
|------|-----|-----|
| 版本号 | 1 | 2 |
| 哈希算法 | 单一 `hashAlgorithm` | 分离为 `fastHashAlgorithm` + `slowHashAlgorithm` |
| 洗牌算法 | 可配置 `shuffleAlgorithm` | 内部固定使用，不暴露配置 |
