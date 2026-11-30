using System.Text.Encodings.Web;
using System.Text.Json;
using SecretVault.Core.Models;

namespace SecretVault.Core.Storage;

public static class VaultStorage
{
    private static readonly JsonSerializerOptions StorageJsonOptions = new()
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
        var doc = JsonSerializer.Deserialize<VaultDocument>(json, StorageJsonOptions)
                  ?? throw new InvalidDataException("加密库文件格式无效。");

        if (doc.Version != VaultDocument.CurrentVersion)
        {
            throw new NotSupportedException($"不支持的 Vault 版本: {doc.Version}");
        }

        return doc;
    }

    public static void SaveAtomic(string filePath, VaultDocument document)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tmpPath = $"{filePath}.tmp";
        string bakPath = $"{filePath}.bak";

        byte[] utf8Bytes = JsonSerializer.SerializeToUtf8Bytes(document, StorageJsonOptions);

        using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(utf8Bytes, 0, utf8Bytes.Length);
            fs.Flush(flushToDisk: true);
        }

        if (File.Exists(filePath))
        {
            File.Copy(filePath, bakPath, overwrite: true);
        }

        File.Move(tmpPath, filePath, overwrite: true);
    }
}
