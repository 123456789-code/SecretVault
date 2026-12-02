using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using SecretVault.Core.Models;

namespace SecretVault.Core.Storage;

public sealed class InvalidVaultFormatException : Exception
{
    public bool LooksLikeLegacyPlaintextJson { get; }

    public InvalidVaultFormatException(string message, bool looksLikeLegacyPlaintextJson = false, Exception? inner = null)
        : base(message, inner)
    {
        LooksLikeLegacyPlaintextJson = looksLikeLegacyPlaintextJson;
    }
}

public static class VaultStorage
{
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;

    internal static readonly JsonSerializerOptions StorageJsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static VaultDocument Load(string filePath)
    {
        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("找不到加密库文件。", filePath);
        }

        string json = File.ReadAllText(filePath);
        return ParseAndValidate(json);
    }

    public static VaultDocument ParseAndValidate(string json)
    {
        JsonDocument rawDoc;
        try
        {
            rawDoc = JsonDocument.Parse(json);
        }
        catch (JsonException ex)
        {
            throw new InvalidVaultFormatException("文件内容不是合法的 JSON 格式。", false, ex);
        }

        using (rawDoc)
        {
            var root = rawDoc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidVaultFormatException("加密库文件顶层必须是 JSON 对象。");
            }

            bool hasVersion = root.TryGetProperty("version", out var versionProp) && versionProp.ValueKind == JsonValueKind.Number;
            bool hasKdf = root.TryGetProperty("kdf", out var kdfProp) && kdfProp.ValueKind == JsonValueKind.Object;
            bool hasPublicKey = root.TryGetProperty("publicKey", out var pubProp) && pubProp.ValueKind == JsonValueKind.String;
            bool hasEncPriv = root.TryGetProperty("encryptedPrivateKey", out var privProp) && privProp.ValueKind == JsonValueKind.Object;
            bool hasGroups = root.TryGetProperty("groups", out var groupsProp) && groupsProp.ValueKind == JsonValueKind.Array;

            if (!hasVersion || !hasKdf || !hasPublicKey || !hasEncPriv || !hasGroups)
            {
                bool looksLegacy = !hasVersion && !hasKdf && !hasPublicKey && !hasEncPriv && root.EnumerateObject().Any();
                string msg = looksLegacy
                    ? "该文件不是 SecretVault 加密库格式（疑似旧版明文 JSON）。如需导入旧数据，请先进入系统后使用「设置 → 导入旧明文 JSON」。"
                    : "加密库文件缺少必要结构字段（version / kdf / publicKey / encryptedPrivateKey / groups）。";
                throw new InvalidVaultFormatException(msg, looksLegacy);
            }
        }

        VaultDocument doc;
        try
        {
            doc = JsonSerializer.Deserialize<VaultDocument>(json, StorageJsonOptions)
                  ?? throw new InvalidVaultFormatException("加密库文件反序列化为空。");
        }
        catch (JsonException ex)
        {
            throw new InvalidVaultFormatException("加密库文件结构损坏，无法解析。", false, ex);
        }

        ValidateDocument(doc);
        return doc;
    }

    public static void ValidateDocument(VaultDocument doc)
    {
        if (doc.Version != VaultDocument.CurrentVersion)
        {
            throw new NotSupportedException($"不支持的 Vault 版本: {doc.Version}");
        }

        if (doc.Kdf is null ||
            !string.Equals(doc.Kdf.Algorithm, "Argon2id", StringComparison.OrdinalIgnoreCase) ||
            doc.Kdf.MemoryKb <= 0 ||
            doc.Kdf.Iterations <= 0 ||
            doc.Kdf.Parallelism <= 0)
        {
            throw new InvalidVaultFormatException("加密库 KDF 参数缺失或无效。");
        }

        byte[] salt = DecodeBase64Required(doc.Kdf.Salt, "kdf.salt");
        if (salt.Length < 8)
        {
            throw new InvalidVaultFormatException("加密库 Salt 长度无效。");
        }

        byte[] pubSpki = DecodeBase64Required(doc.PublicKey, "publicKey");
        try
        {
            using var ecdh = ECDiffieHellman.Create();
            ecdh.ImportSubjectPublicKeyInfo(pubSpki, out _);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidVaultFormatException("加密库公钥无效或已损坏。", false, ex);
        }

        if (doc.EncryptedPrivateKey is null)
        {
            throw new InvalidVaultFormatException("加密库缺少加密私钥封装。");
        }

        ValidateBlob(doc.EncryptedPrivateKey.Nonce, doc.EncryptedPrivateKey.Ciphertext, doc.EncryptedPrivateKey.Tag, "encryptedPrivateKey");

        if (doc.Groups is null)
        {
            throw new InvalidVaultFormatException("加密库缺少 groups 字段。");
        }

        var groupIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var group in doc.Groups)
        {
            if (group is null || string.IsNullOrWhiteSpace(group.Id) || string.IsNullOrWhiteSpace(group.Title))
            {
                throw new InvalidVaultFormatException("加密库存在无效的分组（缺少 id 或 title）。");
            }

            if (!groupIds.Add(group.Id))
            {
                throw new InvalidVaultFormatException($"加密库存在重复的分组 ID: {group.Id}");
            }

            if (group.Items is null)
            {
                throw new InvalidVaultFormatException($"分组「{group.Title}」缺少 items 列表。");
            }

            var itemIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in group.Items)
            {
                if (item is null || string.IsNullOrWhiteSpace(item.Id) || item.Crypto is null)
                {
                    throw new InvalidVaultFormatException($"分组「{group.Title}」存在无效的加密记录。");
                }

                if (!itemIds.Add(item.Id))
                {
                    throw new InvalidVaultFormatException($"分组「{group.Title}」存在重复的记录 ID: {item.Id}");
                }

                DecodeBase64Required(item.Crypto.EphemeralPublicKey, "item.crypto.ephemeralPublicKey");
                ValidateBlob(item.Crypto.Nonce, item.Crypto.Ciphertext, item.Crypto.Tag, "item.crypto");
            }
        }
    }

    public static VaultDocument Clone(VaultDocument document)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(document, StorageJsonOptions);
        return JsonSerializer.Deserialize<VaultDocument>(bytes, StorageJsonOptions)
               ?? throw new InvalidOperationException("无法复制内存 Vault 文档。");
    }

    /// <summary>
    /// 原子写入加密库文件。
    /// 当 failIfExists 为 true 时，严格禁止覆盖已有文件且绝不触碰已有 .bak 备份（防止加载失败后新建库覆盖原库与唯一备份）。
    /// </summary>
    public static void SaveAtomic(string filePath, VaultDocument document, bool failIfExists = false)
    {
        string fullPath = Path.GetFullPath(filePath);
        string? dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        if (failIfExists && File.Exists(fullPath))
        {
            throw new IOException($"目标路径已存在文件，拒绝覆盖：{fullPath}");
        }

        string tmpPath = $"{fullPath}.{Guid.NewGuid():N}.tmp";
        string bakPath = $"{fullPath}.bak";
        byte[] utf8Bytes = JsonSerializer.SerializeToUtf8Bytes(document, StorageJsonOptions);

        try
        {
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(utf8Bytes, 0, utf8Bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            if (failIfExists)
            {
                // overwrite: false 在 OS 层原子拒绝已存在的目标文件，防 TOCTOU 竞态，且不触碰 .bak
                File.Move(tmpPath, fullPath, overwrite: false);
            }
            else
            {
                if (File.Exists(fullPath))
                {
                    File.Copy(fullPath, bakPath, overwrite: true);
                }

                File.Move(tmpPath, fullPath, overwrite: true);
            }
        }
        finally
        {
            if (File.Exists(tmpPath))
            {
                try { File.Delete(tmpPath); } catch { }
            }
        }
    }

    private static byte[] DecodeBase64Required(string? value, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidVaultFormatException($"加密库字段 {fieldName} 为空。");
        }

        try
        {
            byte[] data = Convert.FromBase64String(value);
            if (data.Length == 0)
            {
                throw new InvalidVaultFormatException($"加密库字段 {fieldName} 内容为空。");
            }
            return data;
        }
        catch (FormatException ex)
        {
            throw new InvalidVaultFormatException($"加密库字段 {fieldName} 不是有效的 Base64 数据。", false, ex);
        }
    }

    private static void ValidateBlob(string? nonceB64, string? cipherB64, string? tagB64, string scope)
    {
        byte[] nonce = DecodeBase64Required(nonceB64, $"{scope}.nonce");
        if (nonce.Length != NonceSizeBytes)
        {
            throw new InvalidVaultFormatException($"加密库字段 {scope}.nonce 长度必须为 {NonceSizeBytes} 字节。");
        }

        DecodeBase64Required(cipherB64, $"{scope}.ciphertext");

        byte[] tag = DecodeBase64Required(tagB64, $"{scope}.tag");
        if (tag.Length != TagSizeBytes)
        {
            throw new InvalidVaultFormatException($"加密库字段 {scope}.tag 长度必须为 {TagSizeBytes} 字节。");
        }
    }
}
