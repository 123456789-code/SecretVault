# SecretVault

基于 `.NET 10`（WPF）构建的轻量级本地非对称加密密码与 Recovery Code 管理器。

专为替代不安全的本地明文 JSON 备忘录而设计：**平时以明文目录轻快浏览，点开任意一级词条时使用仅记录在人脑中的主口令按需解密**，退出或超时即刻销毁内存明文。

---

## 核心特性

### 1. 现代混合非对称加密（ECDH + Argon2id + AES-256-GCM）
* **真随机非对称密钥对**：初始化时由操作系统 CSPRNG 生成 `ECDH (NIST P-256)` 密钥对。
* **主口令仅保护私钥封装**：使用抗 GPU/ASIC 暴力破解的 `Argon2id`（64 MB 内存 / 3 轮迭代）将大脑主口令派生为 KEK，通过 `AES-256-GCM` 封装私钥并与明文公钥一起存放在单文件 `vault.json` 头部。
* **读写物理分离**：
  * **新增 / 更新 / 导入词条**：仅使用本地明文公钥为每条记录生成全新临时密钥对（Ephemeral ECDH + `HKDF-SHA256` + `AES-256-GCM`），**全程无需输入主口令**，且二级词条标题与内容一并加密。
  * **查看词条**：仅解密当前点开的那一个一级词条，并在解密完成后立即调用 `CryptographicOperations.ZeroMemory` 清零内存中的 KEK 与私钥。
* **防篡改与防替换（AAD 绑定）**：每条密文通过 AES-GCM AAD 严格绑定 `Version + GroupId + ItemId`，篡改结构或跨组挪移密文均会被直接拒绝。
* **原子落盘与备份**：每次写入采用 `.tmp` 刷盘 → 保留 `.bak` → 原子替换，防止异常断电损坏密码库。

### 2. 零信任本地交互哲学
* **两级层级结构**：主页面明文展示一级词条（如 `Google`、`Github`、`自建VPN服务器`），鉴权仅在进入一级词条时触发。
* **绝对 5 分钟过期 + 即刻失效**：进入详情页启动绝对 5 分钟倒计时，超时自动清空内存并重新锁定；**主动返回主页面、关闭窗口、退入托盘或系统锁屏（`Win + L`）均会立刻销毁会话**。
* **二级词条按住查看（Press-and-Hold）**：支持 **单值密码**、**多条恢复码列表**、**多字段键值对** 三种结构；默认全掩码，鼠标左键按住才显示明文，松手或窗口失焦瞬间恢复隐藏。
* **安全剪贴板与防截屏**：复制敏感值时自动屏蔽 Windows `Win + V` 剪贴板历史与云剪贴板同步，20 秒后自动清空；详情页默认启用 Windows `SetWindowDisplayAffinity` 防截屏/录屏保护。
* **防试探退避冷却**：连续输错主口令 3 次起触发递增短时冷却（3s → 8s → 15s → 上限 30s），不永久锁死。
* **系统托盘与开机自启**：设置页支持一键开关「开机自启」与「关闭窗口时驻留托盘」。

### 3. 绿色便携，绝不使用 AppData
* 所有运行时数据（`vault.json`、`vault.json.bak`、`settings.json`）统一保存在程序同级 `data\` 目录中。
* 安装版以管理员权限安装，并自动为 `{app}\data` 授予普通用户读写权限，升级覆盖安装时自动跳过 `data\*` 不覆盖已有加密库。

---

## 目录结构

```text
SecretVault/
├── SecretVault.Core/        # 核心密码学引擎、原子存储与旧明文 JSON 导入器 (.NET 10)
├── SecretVault.Core.Tests/  # xUnit 单元测试（往返加密、防篡改 AAD、口令轮换、旧格式导入）
├── SecretVault.Wpf/         # 轻量 WPF 桌面端 (.NET 10 Windows)
├── installer/               # Inno Setup 6 中文管理员安装脚本
├── scripts/                 # 自包含发布与安装包构建脚本
└── .github/workflows/       # GitHub Actions 自动测试、打包与 Release 工作流
```

---

## 本地构建与测试

需要安装 [.NET 10 SDK](https://dotnet.microsoft.com/)（Windows x64）：

```powershell
# 构建解决方案
dotnet build -c Release

# 运行核心密码学与存储单元测试
dotnet test -c Release --no-build

# 自包含发布（输出到 artifacts/）
./scripts/Publish-Release.ps1
```

如果本地安装了 [Inno Setup 6](https://jrsoftware.org/isinfo.php)，可直接编译中文安装程序：

```powershell
./scripts/Publish-Release.ps1 -InstallerCompiler "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
```

---

## GitHub Actions 自动构建与发布

仓库已配置 `.github/workflows/installer.yml`：

* **日常推送（`master` / `main`）**：自动运行单元测试、构建 `SecretVault-{version}-Setup-x64.exe` 与 `SHA256SUMS.txt`，并上传为 Workflow Artifact。
* **正式发布到 GitHub Release**（满足以下任一条件即可自动校验 SHA-256 并发布）：
  1. 推送与 `SecretVault.Wpf.csproj` 中 `<Version>` 一致的标签（例如 `git tag v1.0.0 && git push origin v1.0.0`）；
  2. 在 `master` / `main` 提交信息中包含 `[release]`；
  3. 在 GitHub Actions 页面手动运行 `Windows installer` 并勾选发布选项。

---

## 旧明文 JSON 一键迁移

支持直接导入类似以下人类直觉结构的旧版明文 JSON（在「⚙ 设置 → 导入旧明文 JSON」中选择文件，全程仅使用公钥加密写入，原文件不会被修改）：

```json
{
  "Github": {
    "Recovery Code": ["code-1", "code-2"]
  },
  "BanG Dream": {
    "台服引继": { "引继ID": "xxx", "密码": "xxx" }
  },
  "Teamspeak": {
    "服务器root密码": "xxx"
  }
}
```

> 导入并核对无误后，请记得手动安全删除原有的明文 JSON 文件。
