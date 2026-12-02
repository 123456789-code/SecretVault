using System.Security.Cryptography;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Services;
using SecretVault.Core.Storage;

namespace SecretVault.Core.Tests;

public sealed class VaultServiceTests : IDisposable
{
    private readonly string _tempDir;

    public VaultServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"SecretVaultTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private string NewVaultPath() => Path.Combine(_tempDir, $"vault_{Guid.NewGuid():N}.json");

    [Fact]
    public void PublicKeyWrite_And_MasterPassphraseUnlock_RoundTripsAllItemKinds()
    {
        string path = NewVaultPath();
        var service = new VaultService();
        service.InitializeNewVault(path, "My-Brain-Only-Secret-2026!", memoryKb: 8192, iterations: 1);

        var group = service.AddGroup("Google");
        service.AddItem(group.Id, new SecretPayload
        {
            Label = "主密码",
            Kind = SecretItemKind.Single,
            Value = "  SuperSecret\tP@ssword!\nLine2  "
        });
        service.AddItem(group.Id, new SecretPayload
        {
            Label = "备用验证码",
            Kind = SecretItemKind.CodeList,
            Values = ["1111-2222", " 3333-4444 "]
        });
        service.AddItem(group.Id, new SecretPayload
        {
            Label = "台服引继",
            Kind = SecretItemKind.KeyValue,
            Fields =
            [
                new SecretFieldPair { Key = "引继ID", Value = " user_001 " },
                new SecretFieldPair { Key = "密码", Value = "pass:001\t!" }
            ],
            Note = "重要备份"
        });

        string rawDiskJson = File.ReadAllText(path);
        Assert.Contains("Google", rawDiskJson);
        Assert.DoesNotContain("SuperSecret", rawDiskJson);
        Assert.DoesNotContain("1111-2222", rawDiskJson);
        Assert.DoesNotContain("台服引继", rawDiskJson);
        Assert.DoesNotContain("引继ID", rawDiskJson);

        var reloaded = new VaultService();
        reloaded.LoadVault(path);
        var items = reloaded.UnlockGroup(group.Id, "My-Brain-Only-Secret-2026!");

        Assert.Equal(3, items.Count);
        Assert.Equal("  SuperSecret\tP@ssword!\nLine2  ", items[0].Payload.Value);
        Assert.Equal(["1111-2222", " 3333-4444 "], items[1].Payload.Values);
        Assert.Equal(" user_001 ", items[2].Payload.Fields![0].Value);
        Assert.Equal("pass:001\t!", items[2].Payload.Fields![1].Value);
        Assert.Equal("重要备份", items[2].Payload.Note);
    }

    [Fact]
    public void WrongPassphrase_ThrowsInvalidMasterPasswordException()
    {
        string path = NewVaultPath();
        var service = new VaultService();
        service.InitializeNewVault(path, "CorrectPassphrase!", memoryKb: 8192, iterations: 1);
        var group = service.AddGroup("Github");
        service.AddItem(group.Id, new SecretPayload { Label = "Token", Kind = SecretItemKind.Single, Value = "ghp_xxx" });

        Assert.Throws<InvalidMasterPasswordException>(() =>
            service.UnlockGroup(group.Id, "WrongPassphrase!"));
        Assert.False(service.VerifyMasterPassphrase("WrongPassphrase!"));
        Assert.True(service.VerifyMasterPassphrase("CorrectPassphrase!"));
    }

    [Fact]
    public void MovingEncryptedItemAcrossGroups_FailsAadVerification()
    {
        string path = NewVaultPath();
        var service = new VaultService();
        service.InitializeNewVault(path, "MasterKey123", memoryKb: 8192, iterations: 1);

        var groupA = service.AddGroup("GroupA");
        var groupB = service.AddGroup("GroupB");
        service.AddItem(groupA.Id, new SecretPayload { Label = "Secret", Kind = SecretItemKind.Single, Value = "top-secret" });

        var doc = VaultStorage.Load(path);
        var stolenItem = doc.Groups[0].Items[0];
        doc.Groups[1].Items.Add(stolenItem);
        VaultStorage.SaveAtomic(path, doc);

        var tampered = new VaultService();
        tampered.LoadVault(path);

        Assert.ThrowsAny<CryptographicException>(() =>
            tampered.UnlockGroup(groupB.Id, "MasterKey123"));
    }

    [Fact]
    public void ChangeMasterPassphrase_RewrapsPrivateKeyWithoutBreakingExistingItems()
    {
        string path = NewVaultPath();
        var service = new VaultService();
        service.InitializeNewVault(path, "OldPassphrase", memoryKb: 8192, iterations: 1);
        var group = service.AddGroup("Windows");
        service.AddItem(group.Id, new SecretPayload { Label = "Key", Kind = SecretItemKind.Single, Value = "XXXXX-YYYYY" });

        service.ChangeMasterPassphrase("OldPassphrase", "NewStrongerPassphrase");

        Assert.Throws<InvalidMasterPasswordException>(() => service.UnlockGroup(group.Id, "OldPassphrase"));

        var items = service.UnlockGroup(group.Id, "NewStrongerPassphrase");
        Assert.Single(items);
        Assert.Equal("XXXXX-YYYYY", items[0].Payload.Value);
    }

    [Fact]
    public void LegacyJsonImporter_ParsesSingleCodeListAndKeyValue()
    {
        const string legacyJson = """
        {
            "BanG Dream": {
                "台服引继": { "引继ID": "id_tw", "密码": "pw_tw" }
            },
            "Github": {
                "Recovery Code": ["code-1", "code-2"]
            },
            "Teamspeak": {
                "服务器root密码": "root_pw"
            }
        }
        """;

        string path = NewVaultPath();
        var service = new VaultService();
        service.InitializeNewVault(path, "BrainPass", memoryKb: 8192, iterations: 1);

        var result = service.ImportLegacyJsonContent(legacyJson);

        Assert.Equal(3, result.GroupsAdded);
        Assert.Equal(0, result.GroupsMerged);
        Assert.Equal(3, result.ItemsImported);

        var bangGroup = service.Groups.Single(g => g.Title == "BanG Dream");
        var bangItems = service.UnlockGroup(bangGroup.Id, "BrainPass");
        Assert.Equal(SecretItemKind.KeyValue, bangItems[0].Payload.Kind);
        Assert.Equal("id_tw", bangItems[0].Payload.Fields![0].Value);

        var ghGroup = service.Groups.Single(g => g.Title == "Github");
        var ghItems = service.UnlockGroup(ghGroup.Id, "BrainPass");
        Assert.Equal(SecretItemKind.CodeList, ghItems[0].Payload.Kind);
        Assert.Equal(["code-1", "code-2"], ghItems[0].Payload.Values);

        var tsGroup = service.Groups.Single(g => g.Title == "Teamspeak");
        var tsItems = service.UnlockGroup(tsGroup.Id, "BrainPass");
        Assert.Equal(SecretItemKind.Single, tsItems[0].Payload.Kind);
        Assert.Equal("root_pw", tsItems[0].Payload.Value);
    }

    // ==================== 审核问题 1 回归测试：新建库不得覆盖已有原库或唯一备份 ====================
    [Fact]
    public void InitializeNewVault_WhenCorruptedFileAndGoodBackupExist_RefusesOverwriteAndPreservesBoth()
    {
        string path = NewVaultPath();
        string bakPath = $"{path}.bak";

        const string corruptedPrimary = "{ broken json";
        const string preciousBackup = "GOOD_BACKUP_CONTENT_DO_NOT_TOUCH";
        File.WriteAllText(path, corruptedPrimary);
        File.WriteAllText(bakPath, preciousBackup);

        var service = new VaultService();
        Assert.Throws<IOException>(() =>
            service.InitializeNewVault(path, "NewMasterPass!", memoryKb: 8192, iterations: 1));

        Assert.Equal(corruptedPrimary, File.ReadAllText(path));
        Assert.Equal(preciousBackup, File.ReadAllText(bakPath));
        Assert.False(service.IsLoaded);
    }

    [Fact]
    public void SaveAtomic_WithFailIfExists_RejectsIfFileAppearsMidCreation()
    {
        string path = NewVaultPath();
        var setup = new VaultService();
        setup.InitializeNewVault(path, "Pass123", memoryKb: 8192, iterations: 1);
        var doc = VaultStorage.Load(path);

        string target = NewVaultPath();
        File.WriteAllText(target, "APPEARED_CONCURRENTLY");

        Assert.Throws<IOException>(() => VaultStorage.SaveAtomic(target, doc, failIfExists: true));
        Assert.Equal("APPEARED_CONCURRENTLY", File.ReadAllText(target));
        Assert.False(File.Exists($"{target}.bak"));
    }

    // ==================== 审核问题 2 回归测试：严格校验普通 JSON / 旧版明文 JSON / 缺失密钥 ====================
    [Fact]
    public void LoadVault_RejectsEmptyObjectLegacyJsonAndMissingKeys_AcceptsValidEmptyVault()
    {
        string validPath = NewVaultPath();
        var service = new VaultService();
        service.InitializeNewVault(validPath, "ValidPass!", memoryKb: 8192, iterations: 1);

        string emptyObjPath = Path.Combine(_tempDir, "empty.json");
        File.WriteAllText(emptyObjPath, "{}");

        string legacyPath = Path.Combine(_tempDir, "legacy.json");
        File.WriteAllText(legacyPath, """{ "Google": { "Password": "abc" } }""");

        string missingKeysPath = Path.Combine(_tempDir, "missing_keys.json");
        File.WriteAllText(missingKeysPath, """{ "version": 1, "groups": [] }""");

        Assert.Throws<InvalidVaultFormatException>(() => service.LoadVault(emptyObjPath));
        var legacyEx = Assert.Throws<InvalidVaultFormatException>(() => service.LoadVault(legacyPath));
        Assert.True(legacyEx.LooksLikeLegacyPlaintextJson);
        Assert.Throws<InvalidVaultFormatException>(() => service.LoadVault(missingKeysPath));

        // 被拒绝后，原已加载路径和被拒绝文件内容均应保持原状
        Assert.Equal(Path.GetFullPath(validPath), service.VaultPath);
        Assert.Equal("""{ "Google": { "Password": "abc" } }""", File.ReadAllText(legacyPath));

        // 合法空库应正常加载
        var fresh = new VaultService();
        fresh.LoadVault(validPath);
        Assert.True(fresh.IsLoaded);
        Assert.Empty(fresh.Groups);
    }

    // ==================== 审核问题 3 回归测试：写盘失败后不污染内存状态 ====================
    [Fact]
    public void ChangeMasterPassphrase_WhenSaveFails_SubsequentSaveKeepsOldPassphrase()
    {
        string path = NewVaultPath();
        bool failNextSave = false;

        var service = new VaultService((p, doc, failIfExists) =>
        {
            if (failNextSave)
            {
                failNextSave = false;
                throw new IOException("模拟磁盘写入失败");
            }
            VaultStorage.SaveAtomic(p, doc, failIfExists);
        });

        service.InitializeNewVault(path, "OldPassphrase!", memoryKb: 8192, iterations: 1);
        var group = service.AddGroup("Google");

        failNextSave = true;
        Assert.Throws<IOException>(() => service.ChangeMasterPassphrase("OldPassphrase!", "NewPassphrase!"));

        // 随后正常重命名分组并保存成功
        service.RenameGroup(group.Id, "Google Renamed");

        // 重新加载后，应只有旧口令有效，新口令无效
        var reloaded = new VaultService();
        reloaded.LoadVault(path);
        Assert.True(reloaded.VerifyMasterPassphrase("OldPassphrase!"));
        Assert.False(reloaded.VerifyMasterPassphrase("NewPassphrase!"));
        Assert.Equal("Google Renamed", reloaded.Groups.Single().Title);
    }

    [Fact]
    public void ImportLegacyJson_WhenSaveFailsAndRetried_DoesNotDuplicateItems()
    {
        string path = NewVaultPath();
        bool failNextSave = false;

        var service = new VaultService((p, doc, failIfExists) =>
        {
            if (failNextSave)
            {
                failNextSave = false;
                throw new IOException("模拟导入写盘失败");
            }
            VaultStorage.SaveAtomic(p, doc, failIfExists);
        });

        service.InitializeNewVault(path, "BrainPass!", memoryKb: 8192, iterations: 1);
        const string legacyJson = """{ "Github": { "Token": "ghp_123" } }""";

        failNextSave = true;
        Assert.Throws<IOException>(() => service.ImportLegacyJsonContent(legacyJson));
        Assert.Empty(service.Groups);

        // 重试成功，记录只应出现一次
        var result = service.ImportLegacyJsonContent(legacyJson);
        Assert.Equal(1, result.GroupsAdded);
        Assert.Equal(1, result.ItemsImported);

        var group = service.Groups.Single();
        var items = service.UnlockGroup(group.Id, "BrainPass!");
        Assert.Single(items);
        Assert.Equal("ghp_123", items[0].Payload.Value);
    }

    // ==================== 审核问题 8 回归测试：单条记录损坏不阻断同组完好记录只读恢复 ====================
    [Fact]
    public void UnlockGroupWithRecovery_WhenOneItemCorrupted_ReturnsHealthyItemsAndMarksCorrupted()
    {
        string path = NewVaultPath();
        var service = new VaultService();
        service.InitializeNewVault(path, "MasterPass!", memoryKb: 8192, iterations: 1);

        var group = service.AddGroup("Google");
        var healthyItem = service.AddItem(group.Id, new SecretPayload { Label = "主密码", Kind = SecretItemKind.Single, Value = "good-secret" });
        var brokenItem = service.AddItem(group.Id, new SecretPayload { Label = "恢复码", Kind = SecretItemKind.Single, Value = "will-corrupt" });

        // 篡改第二条记录的认证标签模拟单条损坏
        var doc = VaultStorage.Load(path);
        byte[] tagBytes = Convert.FromBase64String(doc.Groups[0].Items[1].Crypto.Tag);
        tagBytes[0] ^= 0xFF;
        doc.Groups[0].Items[1].Crypto.Tag = Convert.ToBase64String(tagBytes);
        VaultStorage.SaveAtomic(path, doc);
        string diskBefore = File.ReadAllText(path);

        var reloaded = new VaultService();
        reloaded.LoadVault(path);

        // 错误口令下，任何记录都不可见
        Assert.Throws<InvalidMasterPasswordException>(() =>
            reloaded.UnlockGroupWithRecovery(group.Id, "WrongPass!"));

        // 严格解锁仍应报错
        Assert.ThrowsAny<CryptographicException>(() =>
            reloaded.UnlockGroup(group.Id, "MasterPass!"));

        // 只读恢复解锁：完好记录可读，损坏记录被明确标出，原文件未被修改
        var recovery = reloaded.UnlockGroupWithRecovery(group.Id, "MasterPass!");
        Assert.True(recovery.HasCorruptedItems);
        Assert.Single(recovery.Items);
        Assert.Equal(healthyItem.Id, recovery.Items[0].Id);
        Assert.Equal("good-secret", recovery.Items[0].Payload.Value);

        Assert.Single(recovery.CorruptedItems);
        Assert.Equal(brokenItem.Id, recovery.CorruptedItems[0].ItemId);
        Assert.Equal(diskBefore, File.ReadAllText(path));
    }
}
