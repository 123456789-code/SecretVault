using System.Security.Cryptography;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Storage;

namespace SecretVault.Core.Services;

public sealed record CorruptedSecretItemInfo(string ItemId, DateTimeOffset UpdatedAt, string ErrorMessage);

public sealed record GroupUnlockResult(
    List<DecryptedSecretItem> Items,
    List<CorruptedSecretItemInfo> CorruptedItems)
{
    public bool HasCorruptedItems => CorruptedItems.Count > 0;
}

public sealed class VaultService
{
    private readonly object _syncRoot = new();
    private readonly Action<string, VaultDocument, bool> _saveAction;

    private VaultDocument? _document;
    private string? _vaultPath;

    public VaultService(Action<string, VaultDocument, bool>? saveAction = null)
    {
        _saveAction = saveAction ?? VaultStorage.SaveAtomic;
    }

    public bool IsLoaded
    {
        get
        {
            lock (_syncRoot)
            {
                return _document is not null && !string.IsNullOrWhiteSpace(_vaultPath);
            }
        }
    }

    public string? VaultPath
    {
        get
        {
            lock (_syncRoot)
            {
                return _vaultPath;
            }
        }
    }

    public IReadOnlyList<VaultGroup> Groups
    {
        get
        {
            lock (_syncRoot)
            {
                return _document?.Groups.ToList() ?? [];
            }
        }
    }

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

        string fullPath = Path.GetFullPath(filePath);
        if (File.Exists(fullPath))
        {
            throw new IOException($"目标路径已存在文件，拒绝覆盖新建：{fullPath}");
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

            lock (_syncRoot)
            {
                // failIfExists: true 严格防止覆盖原库和已有 .bak
                _saveAction(fullPath, doc, true);
                _document = doc;
                _vaultPath = fullPath;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privPkcs8);
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
        }
    }

    public void LoadVault(string filePath)
    {
        // 先完整加载与校验，失败时绝不修改当前 _document 和 _vaultPath
        var loaded = VaultStorage.Load(filePath);
        lock (_syncRoot)
        {
            _document = loaded;
            _vaultPath = Path.GetFullPath(filePath);
        }
    }

    public VaultGroup AddGroup(string title)
    {
        string trimmed = title.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ArgumentException("一级词条标题不能为空。", nameof(title));
        }

        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);
            var group = new VaultGroup
            {
                Id = Guid.NewGuid().ToString("D"),
                Title = trimmed,
                UpdatedAt = DateTimeOffset.UtcNow,
                Items = []
            };
            candidate.Groups.Add(group);

            CommitNoLock(candidate);
            return group;
        }
    }

    public void RenameGroup(string groupId, string newTitle)
    {
        string trimmed = newTitle.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ArgumentException("一级词条标题不能为空。", nameof(newTitle));
        }

        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);
            var group = FindGroup(candidate, groupId);
            group.Title = trimmed;
            group.UpdatedAt = DateTimeOffset.UtcNow;

            CommitNoLock(candidate);
        }
    }

    public void DeleteGroup(string groupId)
    {
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);
            int removed = candidate.Groups.RemoveAll(g => g.Id == groupId);
            if (removed > 0)
            {
                CommitNoLock(candidate);
            }
        }
    }

    /// <summary>
    /// 使用本地明文公钥加密新增二级词条，无需主口令。
    /// </summary>
    public EncryptedSecretItem AddItem(string groupId, SecretPayload payload)
    {
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);
            var group = FindGroup(candidate, groupId);
            byte[] pubSpki = Convert.FromBase64String(candidate.PublicKey);

            string itemId = Guid.NewGuid().ToString("D");
            var envelope = VaultCrypto.EncryptItemPayload(payload, pubSpki, group.Id, itemId, candidate.Version);
            var now = DateTimeOffset.UtcNow;

            var encryptedItem = new EncryptedSecretItem
            {
                Id = itemId,
                UpdatedAt = now,
                Crypto = envelope
            };

            group.Items.Add(encryptedItem);
            group.UpdatedAt = now;
            CommitNoLock(candidate);
            return encryptedItem;
        }
    }

    /// <summary>
    /// 使用本地明文公钥重新生成临时密钥加密更新二级词条。
    /// </summary>
    public void UpdateItem(string groupId, string itemId, SecretPayload payload)
    {
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);
            var group = FindGroup(candidate, groupId);
            var existing = group.Items.FirstOrDefault(i => i.Id == itemId)
                           ?? throw new KeyNotFoundException($"找不到二级词条: {itemId}");

            byte[] pubSpki = Convert.FromBase64String(candidate.PublicKey);
            var now = DateTimeOffset.UtcNow;

            existing.Crypto = VaultCrypto.EncryptItemPayload(payload, pubSpki, group.Id, itemId, candidate.Version);
            existing.UpdatedAt = now;
            group.UpdatedAt = now;
            CommitNoLock(candidate);
        }
    }

    public void DeleteItem(string groupId, string itemId)
    {
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);
            var group = FindGroup(candidate, groupId);
            int removed = group.Items.RemoveAll(i => i.Id == itemId);
            if (removed > 0)
            {
                group.UpdatedAt = DateTimeOffset.UtcNow;
                CommitNoLock(candidate);
            }
        }
    }

    /// <summary>
    /// 严格模式解锁：组内所有记录均必须通过完整性校验，否则抛出异常。
    /// </summary>
    public List<DecryptedSecretItem> UnlockGroup(string groupId, ReadOnlySpan<char> masterPassphrase)
    {
        var result = UnlockGroupCore(groupId, masterPassphrase, allowPartialRecovery: false);
        return result.Items;
    }

    /// <summary>
    /// 支持只读恢复的解锁：严格校验主口令与私钥；若单条记录损坏，返回所有完好记录及损坏明细，不阻断整个分组。
    /// </summary>
    public GroupUnlockResult UnlockGroupWithRecovery(string groupId, ReadOnlySpan<char> masterPassphrase)
    {
        return UnlockGroupCore(groupId, masterPassphrase, allowPartialRecovery: true);
    }

    private GroupUnlockResult UnlockGroupCore(string groupId, ReadOnlySpan<char> masterPassphrase, bool allowPartialRecovery)
    {
        VaultDocument snapshot;
        VaultGroup group;
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            snapshot = VaultStorage.Clone(_document!);
            group = FindGroup(snapshot, groupId);
        }

        byte[]? kek = null;
        byte[]? privPkcs8 = null;

        try
        {
            kek = VaultCrypto.DeriveMasterKek(masterPassphrase, snapshot.Kdf);
            privPkcs8 = VaultCrypto.DecryptPrivateKey(snapshot.EncryptedPrivateKey, kek, snapshot.Version);

            using var ecdhPrivate = ECDiffieHellman.Create();
            ecdhPrivate.ImportPkcs8PrivateKey(privPkcs8, out _);

            var decrypted = new List<DecryptedSecretItem>(group.Items.Count);
            var corrupted = new List<CorruptedSecretItemInfo>();

            foreach (var item in group.Items)
            {
                try
                {
                    var payload = VaultCrypto.DecryptItemPayload(
                        item.Crypto,
                        ecdhPrivate,
                        group.Id,
                        item.Id,
                        snapshot.Version);

                    decrypted.Add(new DecryptedSecretItem
                    {
                        Id = item.Id,
                        UpdatedAt = item.UpdatedAt,
                        Payload = payload
                    });
                }
                catch (Exception ex) when (allowPartialRecovery && ex is CryptographicException or FormatException or System.Text.Json.JsonException)
                {
                    corrupted.Add(new CorruptedSecretItemInfo(item.Id, item.UpdatedAt, ex.Message));
                }
            }

            return new GroupUnlockResult(decrypted, corrupted);
        }
        finally
        {
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
            if (privPkcs8 is not null) CryptographicOperations.ZeroMemory(privPkcs8);
        }
    }

    public bool VerifyMasterPassphrase(ReadOnlySpan<char> masterPassphrase)
    {
        VaultDocument snapshot;
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            snapshot = VaultStorage.Clone(_document!);
        }

        byte[]? kek = null;
        byte[]? privPkcs8 = null;

        try
        {
            kek = VaultCrypto.DeriveMasterKek(masterPassphrase, snapshot.Kdf);
            privPkcs8 = VaultCrypto.DecryptPrivateKey(snapshot.EncryptedPrivateKey, kek, snapshot.Version);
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
    /// 修改主口令：在独立副本上重新封装私钥，写盘成功后再原子切换内存状态。
    /// 整个过程在锁内串行执行，防止与其他写入交错导致旧口令被意外提交或丢失。
    /// </summary>
    public void ChangeMasterPassphrase(ReadOnlySpan<char> oldPassphrase, ReadOnlySpan<char> newPassphrase)
    {
        if (newPassphrase.IsEmpty)
        {
            throw new ArgumentException("新主口令不能为空。", nameof(newPassphrase));
        }

        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);

            byte[]? oldKek = null;
            byte[]? newKek = null;
            byte[]? privPkcs8 = null;

            try
            {
                oldKek = VaultCrypto.DeriveMasterKek(oldPassphrase, candidate.Kdf);
                privPkcs8 = VaultCrypto.DecryptPrivateKey(candidate.EncryptedPrivateKey, oldKek, candidate.Version);

                var newKdf = VaultCrypto.CreateDefaultKdfParameters(
                    candidate.Kdf.MemoryKb,
                    candidate.Kdf.Iterations,
                    candidate.Kdf.Parallelism);

                newKek = VaultCrypto.DeriveMasterKek(newPassphrase, newKdf);
                var newEncryptedPriv = VaultCrypto.EncryptPrivateKey(privPkcs8, newKek, candidate.Version);

                candidate.Kdf = newKdf;
                candidate.EncryptedPrivateKey = newEncryptedPriv;

                CommitNoLock(candidate);
            }
            finally
            {
                if (oldKek is not null) CryptographicOperations.ZeroMemory(oldKek);
                if (newKek is not null) CryptographicOperations.ZeroMemory(newKek);
                if (privPkcs8 is not null) CryptographicOperations.ZeroMemory(privPkcs8);
            }
        }
    }

    /// <summary>
    /// 导入旧明文 JSON，全程仅使用本地公钥加密，无需输入主口令。
    /// 在独立副本上完成全部导入并写盘成功后再提交内存，失败重试不会产生重复记录。
    /// </summary>
    public LegacyImportResult ImportLegacyJson(string legacyJsonPath)
    {
        string jsonContent = File.ReadAllText(legacyJsonPath);
        return ImportLegacyJsonContent(jsonContent);
    }

    public LegacyImportResult ImportLegacyJsonContent(string jsonContent)
    {
        var parsedGroups = LegacyJsonImporter.Parse(jsonContent);

        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var candidate = VaultStorage.Clone(_document!);
            byte[] pubSpki = Convert.FromBase64String(candidate.PublicKey);
            var now = DateTimeOffset.UtcNow;

            int groupsAdded = 0;
            int groupsMerged = 0;
            int itemsImported = 0;

            foreach (var parsed in parsedGroups)
            {
                var existingGroup = candidate.Groups.FirstOrDefault(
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
                    candidate.Groups.Add(targetGroup);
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
                    var envelope = VaultCrypto.EncryptItemPayload(payload, pubSpki, targetGroup.Id, itemId, candidate.Version);
                    targetGroup.Items.Add(new EncryptedSecretItem
                    {
                        Id = itemId,
                        UpdatedAt = now,
                        Crypto = envelope
                    });
                    itemsImported++;
                }
            }

            CommitNoLock(candidate);
            return new LegacyImportResult(groupsAdded, groupsMerged, itemsImported);
        }
    }

    public string ExportPublicKeyPem()
    {
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            byte[] spki = Convert.FromBase64String(_document!.PublicKey);
            return PemEncoding.WriteString("PUBLIC KEY", spki);
        }
    }

    public void ExportVaultCopy(string destinationPath)
    {
        lock (_syncRoot)
        {
            EnsureLoadedNoLock();
            var snapshot = VaultStorage.Clone(_document!);
            _saveAction(destinationPath, snapshot, false);
        }
    }

    private static VaultGroup FindGroup(VaultDocument doc, string groupId)
    {
        return doc.Groups.FirstOrDefault(g => g.Id == groupId)
               ?? throw new KeyNotFoundException($"找不到一级词条: {groupId}");
    }

    private void EnsureLoadedNoLock()
    {
        if (_document is null || string.IsNullOrWhiteSpace(_vaultPath))
        {
            throw new InvalidOperationException("尚未初始化或加载 Vault 文件。");
        }
    }

    private void CommitNoLock(VaultDocument candidate)
    {
        _saveAction(_vaultPath!, candidate, false);
        _document = candidate;
    }
}
