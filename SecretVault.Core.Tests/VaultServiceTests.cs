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
            Value = "SuperSecretP@ssword!"
        });
        service.AddItem(group.Id, new SecretPayload
        {
            Label = "备用验证码",
            Kind = SecretItemKind.CodeList,
            Values = ["1111-2222", "3333-4444"]
        });
        service.AddItem(group.Id, new SecretPayload
        {
            Label = "台服引继",
            Kind = SecretItemKind.KeyValue,
            Fields =
            [
                new SecretFieldPair { Key = "引继ID", Value = "user_001" },
                new SecretFieldPair { Key = "密码", Value = "pass_001" }
            ],
            Note = "重要备份"
        });

        // 验证磁盘文件只包含一级标题，不包含任何二级标题或敏感明文
        string rawDiskJson = File.ReadAllText(path);
        Assert.Contains("Google", rawDiskJson);
        Assert.DoesNotContain("SuperSecretP@ssword!", rawDiskJson);
        Assert.DoesNotContain("1111-2222", rawDiskJson);
        Assert.DoesNotContain("台服引继", rawDiskJson);
        Assert.DoesNotContain("引继ID", rawDiskJson);

        // 重新加载并解锁该组
        var reloaded = new VaultService();
        reloaded.LoadVault(path);
        var items = reloaded.UnlockGroup(group.Id, "My-Brain-Only-Secret-2026!");

        Assert.Equal(3, items.Count);
        Assert.Equal("SuperSecretP@ssword!", items[0].Payload.Value);
        Assert.Equal(["1111-2222", "3333-4444"], items[1].Payload.Values);
        Assert.Equal("user_001", items[2].Payload.Fields![0].Value);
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

        // 模拟攻击者把 GroupA 的密文条目剪切粘贴到 GroupB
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
}
