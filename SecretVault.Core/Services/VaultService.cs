using System.Security.Cryptography;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Storage;

namespace SecretVault.Core.Services;

public sealed class VaultService
{
    private VaultDocument? _document;
    private string? _vaultPath;

    public bool IsLoaded => _document is not null && !string.IsNullOrWhiteSpace(_vaultPath);
    public string? VaultPath => _vaultPath;
    public IReadOnlyList<VaultGroup> Groups => _document?.Groups ?? [];

    public void InitializeNewVault(
        string filePath,
        ReadOnlySpan<char> masterPassphrase,
        int memoryKb = 65536,
        int iterations = 3,
        int parallelism = 1)
    {
        if (masterPassphrase.IsEmpty)
        {
            throw new ArgumentException("主口令不能为空。", nameof(masterPassphrase));
        }

        var kdf = VaultCrypto.CreateDefaultKdfParameters(memoryKb, iterations, parallelism);
        (byte[] pubSpki, byte[] privPkcs8) = VaultCrypto.GenerateKeyPair();
        byte[]? kek = null;

        try
        {
            kek = VaultCrypto.DeriveMasterKek(masterPassphrase, kdf);
            var encryptedPrivateKey = VaultCrypto.EncryptPrivateKey(privPkcs8, kek, VaultDocument.CurrentVersion);

            var doc = new VaultDocument
            {
                Version = VaultDocument.CurrentVersion,
                Kdf = kdf,
                PublicKey = Convert.ToBase64String(pubSpki),
                EncryptedPrivateKey = encryptedPrivateKey,
                Groups = []
            };

            VaultStorage.SaveAtomic(filePath, doc);
            _document = doc;
            _vaultPath = filePath;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privPkcs8);
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
        }
    }

    public void LoadVault(string filePath)
    {
        _document = VaultStorage.Load(filePath);
        _vaultPath = filePath;
    }

    public VaultGroup AddGroup(string title)
    {
        EnsureLoaded();
        string trimmed = title.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ArgumentException("一级词条标题不能为空。", nameof(title));
        }

        var group = new VaultGroup
        {
            Id = Guid.NewGuid().ToString("D"),
            Title = trimmed,
            UpdatedAt = DateTimeOffset.UtcNow,
            Items = []
        };

        _document!.Groups.Add(group);
        Save();
        return group;
    }

    public void RenameGroup(string groupId, string newTitle)
    {
        EnsureLoaded();
        string trimmed = newTitle.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ArgumentException("一级词条标题不能为空。", nameof(newTitle));
        }

        var group = FindGroup(groupId);
        group.Title = trimmed;
        group.UpdatedAt = DateTimeOffset.UtcNow;
        Save();
    }

    public void DeleteGroup(string groupId)
    {
        EnsureLoaded();
        int removed = _document!.Groups.RemoveAll(g => g.Id == groupId);
        if (removed > 0)
        {
            Save();
        }
    }

    /// <summary>
    /// 使用本地明文公钥加密新增二级词条，无需主口令。
    /// </summary>
    public EncryptedSecretItem AddItem(string groupId, SecretPayload payload)
    {
        EnsureLoaded();
        var group = FindGroup(groupId);
        byte[] pubSpki = Convert.FromBase64String(_document!.PublicKey);

        string itemId = Guid.NewGuid().ToString("D");
        var envelope = VaultCrypto.EncryptItemPayload(payload, pubSpki, group.Id, itemId, _document.Version);
        var now = DateTimeOffset.UtcNow;

        var encryptedItem = new EncryptedSecretItem
        {
            Id = itemId,
            UpdatedAt = now,
            Crypto = envelope
        };

        group.Items.Add(encryptedItem);
        group.UpdatedAt = now;
        Save();
        return encryptedItem;
    }

    /// <summary>
    /// 使用本地明文公钥重新生成临时密钥加密更新二级词条。
    /// </summary>
    public void UpdateItem(string groupId, string itemId, SecretPayload payload)
    {
        EnsureLoaded();
        var group = FindGroup(groupId);
        var existing = group.Items.FirstOrDefault(i => i.Id == itemId)
                       ?? throw new KeyNotFoundException($"找不到二级词条: {itemId}");

        byte[] pubSpki = Convert.FromBase64String(_document!.PublicKey);
        var now = DateTimeOffset.UtcNow;

        existing.Crypto = VaultCrypto.EncryptItemPayload(payload, pubSpki, group.Id, itemId, _document.Version);
        existing.UpdatedAt = now;
        group.UpdatedAt = now;
        Save();
    }

    public void DeleteItem(string groupId, string itemId)
    {
        EnsureLoaded();
        var group = FindGroup(groupId);
        int removed = group.Items.RemoveAll(i => i.Id == itemId);
        if (removed > 0)
        {
            group.UpdatedAt = DateTimeOffset.UtcNow;
            Save();
        }
    }

    /// <summary>
    /// 验证主口令并仅解密指定一级词条下的所有二级词条，完成后立即清零内存私钥与 KEK。
    /// </summary>
    public List<DecryptedSecretItem> UnlockGroup(string groupId, ReadOnlySpan<char> masterPassphrase)
    {
        EnsureLoaded();
        var group = FindGroup(groupId);

        byte[]? kek = null;
        byte[]? privPkcs8 = null;

        try
        {
            kek = VaultCrypto.DeriveMasterKek(masterPassphrase, _document!.Kdf);
            privPkcs8 = VaultCrypto.DecryptPrivateKey(_document.EncryptedPrivateKey, kek, _document.Version);

            using var ecdhPrivate = ECDiffieHellman.Create();
            ecdhPrivate.ImportPkcs8PrivateKey(privPkcs8, out _);

            var decrypted = new List<DecryptedSecretItem>(group.Items.Count);
            foreach (var item in group.Items)
            {
                var payload = VaultCrypto.DecryptItemPayload(
                    item.Crypto,
                    ecdhPrivate,
                    group.Id,
                    item.Id,
                    _document.Version);

                decrypted.Add(new DecryptedSecretItem
                {
                    Id = item.Id,
                    UpdatedAt = item.UpdatedAt,
                    Payload = payload
                });
            }

            return decrypted;
        }
        finally
        {
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
            if (privPkcs8 is not null) CryptographicOperations.ZeroMemory(privPkcs8);
        }
    }

    public bool VerifyMasterPassphrase(ReadOnlySpan<char> masterPassphrase)
    {
        EnsureLoaded();
        byte[]? kek = null;
        byte[]? privPkcs8 = null;

        try
        {
            kek = VaultCrypto.DeriveMasterKek(masterPassphrase, _document!.Kdf);
            privPkcs8 = VaultCrypto.DecryptPrivateKey(_document.EncryptedPrivateKey, kek, _document.Version);
            return true;
        }
        catch (InvalidMasterPasswordException)
        {
            return false;
        }
        finally
        {
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
            if (privPkcs8 is not null) CryptographicOperations.ZeroMemory(privPkcs8);
        }
    }

    /// <summary>
    /// 修改主口令：仅使用新口令重新封装私钥，所有已加密的词条密文保持原样不动。
    /// </summary>
    public void ChangeMasterPassphrase(ReadOnlySpan<char> oldPassphrase, ReadOnlySpan<char> newPassphrase)
    {
        EnsureLoaded();
        if (newPassphrase.IsEmpty)
        {
            throw new ArgumentException("新主口令不能为空。", nameof(newPassphrase));
        }

        byte[]? oldKek = null;
        byte[]? newKek = null;
        byte[]? privPkcs8 = null;

        try
        {
            oldKek = VaultCrypto.DeriveMasterKek(oldPassphrase, _document!.Kdf);
            privPkcs8 = VaultCrypto.DecryptPrivateKey(_document.EncryptedPrivateKey, oldKek, _document.Version);

            var newKdf = VaultCrypto.CreateDefaultKdfParameters(
                _document.Kdf.MemoryKb,
                _document.Kdf.Iterations,
                _document.Kdf.Parallelism);

            newKek = VaultCrypto.DeriveMasterKek(newPassphrase, newKdf);
            var newEncryptedPriv = VaultCrypto.EncryptPrivateKey(privPkcs8, newKek, _document.Version);

            _document.Kdf = newKdf;
            _document.EncryptedPrivateKey = newEncryptedPriv;
            Save();
        }
        finally
        {
            if (oldKek is not null) CryptographicOperations.ZeroMemory(oldKek);
            if (newKek is not null) CryptographicOperations.ZeroMemory(newKek);
            if (privPkcs8 is not null) CryptographicOperations.ZeroMemory(privPkcs8);
        }
    }

    /// <summary>
    /// 导入旧明文 JSON，全程仅使用本地公钥加密，无需输入主口令。
    /// </summary>
    public LegacyImportResult ImportLegacyJson(string legacyJsonPath)
    {
        EnsureLoaded();
        string jsonContent = File.ReadAllText(legacyJsonPath);
        return ImportLegacyJsonContent(jsonContent);
    }

    public LegacyImportResult ImportLegacyJsonContent(string jsonContent)
    {
        EnsureLoaded();
        var parsedGroups = LegacyJsonImporter.Parse(jsonContent);
        byte[] pubSpki = Convert.FromBase64String(_document!.PublicKey);
        var now = DateTimeOffset.UtcNow;

        int groupsAdded = 0;
        int groupsMerged = 0;
        int itemsImported = 0;

        foreach (var parsed in parsedGroups)
        {
            var existingGroup = _document.Groups.FirstOrDefault(
                g => string.Equals(g.Title, parsed.Title, StringComparison.OrdinalIgnoreCase));

            VaultGroup targetGroup;
            if (existingGroup is null)
            {
                targetGroup = new VaultGroup
                {
                    Id = Guid.NewGuid().ToString("D"),
                    Title = parsed.Title,
                    UpdatedAt = now,
                    Items = []
                };
                _document.Groups.Add(targetGroup);
                groupsAdded++;
            }
            else
            {
                targetGroup = existingGroup;
                targetGroup.UpdatedAt = now;
                groupsMerged++;
            }

            foreach (var payload in parsed.Items)
            {
                string itemId = Guid.NewGuid().ToString("D");
                var envelope = VaultCrypto.EncryptItemPayload(payload, pubSpki, targetGroup.Id, itemId, _document.Version);
                targetGroup.Items.Add(new EncryptedSecretItem
                {
                    Id = itemId,
                    UpdatedAt = now,
                    Crypto = envelope
                });
                itemsImported++;
            }
        }

        Save();
        return new LegacyImportResult(groupsAdded, groupsMerged, itemsImported);
    }

    public string ExportPublicKeyPem()
    {
        EnsureLoaded();
        byte[] spki = Convert.FromBase64String(_document!.PublicKey);
        return PemEncoding.WriteString("PUBLIC KEY", spki);
    }

    public void ExportVaultCopy(string destinationPath)
    {
        EnsureLoaded();
        VaultStorage.SaveAtomic(destinationPath, _document!);
    }

    private VaultGroup FindGroup(string groupId)
    {
        return _document!.Groups.FirstOrDefault(g => g.Id == groupId)
               ?? throw new KeyNotFoundException($"找不到一级词条: {groupId}");
    }

    private void EnsureLoaded()
    {
        if (!IsLoaded)
        {
            throw new InvalidOperationException("尚未初始化或加载 Vault 文件。");
        }
    }

    private void Save()
    {
        VaultStorage.SaveAtomic(_vaultPath!, _document!);
    }
}
