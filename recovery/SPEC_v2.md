# SecretVault v2 加密协议与数据格式白皮书（SPEC_v2）

本规范完整定义了 SecretVault v2（`version = 2`）加密库文件 `vault.json` 的密码学原语、密钥派生层级、AAD 绑定格式与解密还原步骤。任何具备标准密码学库（Argon2id + HKDF-SHA256 + AES-256-GCM）的编程语言均可对照本文档在数十行代码内 100% 独立还原全部明文。

---

## 1. 密码学原语与后量子安全基线

SecretVault v2 彻底移除了 v1 中的非对称算法（`ECDH NIST P-256`），全链路仅使用满足 NIST 与 NSA CNSA 2.0 标准的对称密码原语：

| 用途 | 算法 | 参数 |
| :--- | :--- | :--- |
| 口令密钥派生（KDF） | `Argon2id` | `memoryKb`（默认 `65536` KiB）、`iterations`（默认 `3`）、`parallelism`（默认 `1`）、`salt`（16 字节随机）、输出 `32` 字节 |
| 词条密钥派生 | `HKDF-SHA256`（RFC 5869） | `IKM = VMK (32B)`、`salt = item.crypto.salt (16B)`、`info = AAD`、输出 `32` 字节 |
| 认证加密（AEAD） | `AES-256-GCM` | 密钥 `32` 字节、Nonce `12` 字节、Authentication Tag `16` 字节、严格 AAD 绑定 |
| 文本与二进制编码 | UTF-8 / Standard Base64（RFC 4648） | 所有二进制字段均以标准 Base64 编码存储 |

---

## 2. JSON Schema（`version = 2`）

```json
{
  "version": 2,
  "kdf": {
    "algorithm": "Argon2id",
    "salt": "<base64: 16 bytes>",
    "memoryKb": 65536,
    "iterations": 3,
    "parallelism": 1
  },
  "encryptedMasterKey": {
    "nonce": "<base64: 12 bytes>",
    "ciphertext": "<base64: 32 bytes>",
    "tag": "<base64: 16 bytes>"
  },
  "groups": [
    {
      "id": "<group-id: UUID string>",
      "title": "<group-title: plaintext UTF-8>",
      "updatedAt": "<ISO-8601 DateTimeOffset>",
      "items": [
        {
          "id": "<item-id: UUID string>",
          "updatedAt": "<ISO-8601 DateTimeOffset>",
          "crypto": {
            "salt": "<base64: 16 bytes>",
            "nonce": "<base64: 12 bytes>",
            "ciphertext": "<base64: variable length>",
            "tag": "<base64: 16 bytes>"
          }
        }
      ]
    }
  ]
}
```

> **重要说明**：v2 格式中彻底不包含 `publicKey`、`encryptedPrivateKey`、`ephemeralPublicKey` 字段。

---

## 3. 完整解密还原算法步骤

给定 `vault.json` 与用户主口令 `passphrase`（UTF-8 字符串）：

### 步骤 1：从主口令派生 KEK（32 字节）
1. 将 `passphrase` 编码为 UTF-8 字节串 `password_bytes`（不含 BOM、不含换行符）。
2. 将 `kdf.salt` 做 Base64 解码得到 `kdf_salt`（16 字节）。
3. 调用 `Argon2id`：
   - `password = password_bytes`
   - `salt = kdf_salt`
   - `memory_cost = kdf.memoryKb`（单位：KiB）
   - `time_cost = kdf.iterations`
   - `parallelism = kdf.parallelism`
   - `output_length = 32` 字节 → 得到 `KEK`。

### 步骤 2：解封库级主密钥 VMK（32 字节）
1. 构造 AAD（精确 ASCII/UTF-8 字节串，无尾部空字节）：
   ```text
   aad_vmk = UTF8("SecretVault:VaultMasterKey:v2")
   ```
2. Base64 解码 `encryptedMasterKey.nonce`（12 字节）、`ciphertext`（32 字节）、`tag`（16 字节）。
3. 使用 `AES-256-GCM` 解密：
   ```text
   VMK = AES-256-GCM-Decrypt(key=KEK, nonce=nonce, ciphertext=ciphertext, tag=tag, aad=aad_vmk)
   ```
   - 若认证标签校验失败，说明主口令错误或主密钥封装被篡改。
   - 若解密成功，得到 32 字节 `VMK`（注意：部分语言库如 Python `cryptography` 要求将 `ciphertext || tag` 拼接作为输入）。

### 步骤 3：逐条派生 DEK 并解密词条载荷
对 `groups` 中的每个分组 `group` 及其 `items` 中的每条记录 `item`：
1. 构造词条级 AAD（精确 UTF-8 字节串）：
   ```text
   aad_item = UTF8("SecretVault:Item:v2:" + group.id + ":" + item.id)
   ```
2. Base64 解码 `item.crypto.salt`（16 字节）。
3. 使用 `HKDF-SHA256` 派生 32 字节词条数据加密密钥 `DEK`：
   ```text
   DEK = HKDF-SHA256(ikm=VMK, salt=item_salt, info=aad_item, length=32)
   ```
4. Base64 解码 `item.crypto.nonce`（12 字节）、`ciphertext`、`tag`（16 字节）。
5. 使用 `AES-256-GCM` 解密：
   ```text
   plaintext_utf8 = AES-256-GCM-Decrypt(key=DEK, nonce=nonce, ciphertext=ciphertext, tag=tag, aad=aad_item)
   ```
6. 将 `plaintext_utf8` 按 UTF-8 解析为 JSON 对象 `SecretPayload`：
   ```json
   {
     "label": "二级词条标题",
     "kind": "Single | CodeList | KeyValue",
     "value": "单值内容（Single 时存在）",
     "values": ["恢复码1", "恢复码2"],
     "fields": [{ "key": "字段名", "value": "字段值" }],
     "note": "可选备注"
   }
   ```

---

## 4. 内存与操作安全建议

- 解密完成后立即清零内存中的 `password_bytes`、`KEK`、`VMK`、`DEK` 及明文缓冲区。
- 禁止通过命令行参数明文传入口令（防止进入 Shell 历史或进程命令行列表）。
- 如导出明文 JSON 文件用于核对或迁移，使用完毕后务必立即彻底删除。
