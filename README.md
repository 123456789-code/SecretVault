# SecretVault

基于 `.NET 10`（WPF）构建的轻量级本地后量子对称加密密码与 Recovery Code 管理器。

专为替代不安全的本地明文 JSON 备忘录而设计：**平时以明文目录轻快浏览，点开任意一级词条时使用仅记录在人脑中的主口令按需解密**，退出或超时即刻销毁内存明文与会话主密钥。

---

## 核心特性

### 1. v2 纯对称后量子加密（Argon2id + HKDF-SHA256 + AES-256-GCM）
* **后量子安全基线（满足 NSA CNSA 2.0）**：彻底移除 v1 中的 `ECDH P-256` 非对称算法，不暴露任何明文公钥或临时公钥；全链路仅采用 256-bit 对称原语与 SHA-256。
* **两层信封密钥架构**：
  * **外层（KEK → VMK）**：使用抗 GPU/ASIC 暴力破解的 `Argon2id`（默认 64 MiB 内存 / 3 轮迭代 / 16 字节随机盐）将大脑主口令派生为 256-bit `KEK`，通过 `AES-256-GCM`（AAD = `SecretVault:VaultMasterKey:v2`）封装 32 字节真随机库级主密钥 `VMK`。更换主口令时仅重加密 `VMK`，无需重加密全部词条。
  * **内层（VMK → DEK → 词条密文）**：每条词条每次写入均生成全新 16 字节随机 `salt` 与 12 字节随机 `nonce`，通过 `HKDF-SHA256(ikm=VMK, salt=itemSalt, info=AAD)` 派生独立 256-bit `DEK`，并用 `AES-256-GCM` 加密词条载荷（标题与内容一并加密）。
* **防篡改与防替换（AAD 绑定）**：每条密文通过 AAD 严格绑定 `SecretVault:Item:v2:{group_id}:{item_id}`，篡改结构、跨组挪移密文或修改标签均会被直接拒绝。
* **v1 → v2 无损自动迁移**：首次打开旧版 `v1` 加密库并验证主口令时，强制先在同目录落盘备份 `vault.v1.bak.<timestamp>.json`，在内存中解出全部词条并以 `v2` 协议重加密写入 `.tmp`，经完整自检解密验证 100% 一致后再原子替换正式库文件。
* **内存即时擦除**：口令字节、`KEK`、`DEK`、明文缓冲用完即调用 `CryptographicOperations.ZeroMemory` 清零；退回主页面、超时、锁屏或退出程序时立刻擦除内存中的活跃 `VMK`。

### 2. 最小还原冷备环境（`SecretVault.Recovery` + `recover.py` + `SPEC_v2.md`）
* **`SecretVault.Recovery.exe`**：独立于 WPF 的 Windows 单文件自包含控制台解密器（无需预装 .NET Runtime），同时兼容只读还原 `v2`（主力）与 `v1`（历史兼容）；禁止通过命令行参数明文传入口令。
* **`recover.py`**：约 110 行的纯 Python 3 跨平台兜底解密脚本（依赖 `argon2-cffi` + `cryptography`），可在 macOS / Linux / Windows 独立还原。
* **`SPEC_v2.md`**：完整的加密协议与算法白皮书，确保长期冷备不依赖特定软件版本。

### 3. 零信任本地交互与便携存储
* **两级层级结构**：主页面明文展示一级词条，鉴权仅在进入一级词条时触发。
* **绝对 5 分钟过期 + 即刻失效**：进入详情页启动绝对 5 分钟倒计时，超时自动清空内存并重新锁定；**主动返回主页面、关闭窗口、退入托盘或系统锁屏（`Win + L`）均会立刻销毁会话并擦除 `VMK`**。
* **二级词条按住查看（Press-and-Hold）**：支持 **单值密码**、**多条恢复码列表**、**多字段键值对** 三种结构；默认全掩码，鼠标左键按住才显示明文，松手或窗口失焦瞬间恢复隐藏。
* **安全剪贴板与防截屏**：复制敏感值时自动屏蔽 Windows `Win + V` 剪贴板历史与云同步，20 秒后自动清空；详情页默认启用 Windows `SetWindowDisplayAffinity` 防截屏/录屏保护。
* **绿色便携，绝不使用 AppData**：所有运行时数据（`vault.json`、`vault.json.bak`、`settings.json`）统一保存在程序同级 `data\` 目录中。

---

## 目录结构

```text
SecretVault/
├── SecretVault.Core/        # 核心 v2 后量子密码学引擎、v1→v2 迁移、原子存储与只读还原服务 (.NET 10)
├── SecretVault.Core.Tests/  # xUnit 单元测试（v2 往返、AAD 防篡改、口令轮换、v1→v2 迁移与恢复）
├── SecretVault.Recovery/    # 单文件自包含最小只读解密 CLI（兼容 v2 与 v1）
├── SecretVault.Wpf/         # 轻量 WPF 桌面端 (.NET 10 Windows)
├── recovery/                # 跨平台 Python 兜底脚本 recover.py 与算法白皮书 SPEC_v2.md
├── installer/               # Inno Setup 6 中文管理员安装脚本
├── scripts/                 # 自包含发布、安装包与最小还原冷备包构建脚本
└── .github/workflows/       # GitHub Actions 自动测试、打包与 Release 工作流
```

---

## 本地构建、测试与打包

需要安装 [.NET 10 SDK](https://dotnet.microsoft.com/)（Windows x64）：

```powershell
# 构建全部项目
dotnet build -c Release

# 运行核心密码学与迁移单元测试
dotnet test -c Release --no-build

# 自包含发布桌面端（输出到 artifacts/）
./scripts/Publish-Release.ps1

# 生成最小还原冷备包（输出到 artifacts/SecretVault-Recovery-Kit/）
./scripts/Build-RecoveryKit.ps1
```
