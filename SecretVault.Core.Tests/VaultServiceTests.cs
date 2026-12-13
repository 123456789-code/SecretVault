using System.Security.Cryptography;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Services;
using SecretVault.Core.Storage;

namespace SecretVault.Core.Tests;

public sealed class VaultServiceTests : IDisposable {
	private readonly string TempDir;

	public VaultServiceTests() {
		TempDir = Path.Combine(Path.GetTempPath(), $"SecretVaultTests_{Guid.NewGuid():N}");
		Directory.CreateDirectory(TempDir);
	}

	public void Dispose() {
		if (Directory.Exists(TempDir)) {
			Directory.Delete(TempDir, recursive: true);
		}
	}

	private string NewVaultPath(string prefix = "vault") {
		return Path.Combine(TempDir, $"{prefix}_{Guid.NewGuid():N}.json");
	}

	[Fact]
	public void V2SymmetricWrite_And_MasterPassphraseUnlock_RoundTripsAllItemKinds() {
		string path = NewVaultPath();
		using var service = new VaultService();
		service.InitializeNewVault(path, "My-Brain-Only-Secret-2026!", memory_kb: 8192, iterations: 1);

		Assert.Equal(VaultDocument.CURRENT_VERSION, service.VaultVersion);

		VaultGroup group = service.AddGroup("Google");
		service.AddItem(group.Id, new SecretPayload {
			Label = "主密码",
			Kind = SecretItemKind.Single,
			Value = "  SuperSecret\tP@ssword!\nLine2  "
		}, "My-Brain-Only-Secret-2026!");
		service.AddItem(group.Id, new SecretPayload {
			Label = "备用验证码",
			Kind = SecretItemKind.CodeList,
			Values = ["1111-2222", " 3333-4444 "]
		}, "My-Brain-Only-Secret-2026!");
		service.AddItem(group.Id, new SecretPayload {
			Label = "台服引继",
			Kind = SecretItemKind.KeyValue,
			Fields = [
				new SecretFieldPair { Key = "引继ID", Value = " user_001 " },
				new SecretFieldPair { Key = "密码", Value = "pass:001\t!" }
			],
			Note = "重要备份"
		}, "My-Brain-Only-Secret-2026!");

		string raw_disk_json = File.ReadAllText(path);
		Assert.Contains("\"version\": 2", raw_disk_json);
		Assert.Contains("\"encryptedMasterKey\"", raw_disk_json);
		Assert.DoesNotContain("\"publicKey\"", raw_disk_json);
		Assert.DoesNotContain("\"encryptedPrivateKey\"", raw_disk_json);
		Assert.DoesNotContain("\"ephemeralPublicKey\"", raw_disk_json);
		Assert.Contains("Google", raw_disk_json);
		Assert.DoesNotContain("SuperSecret", raw_disk_json);
		Assert.DoesNotContain("1111-2222", raw_disk_json);
		Assert.DoesNotContain("台服引继", raw_disk_json);
		Assert.DoesNotContain("引继ID", raw_disk_json);

		using var reloaded = new VaultService();
		reloaded.LoadVault(path);
		List<DecryptedSecretItem> items = reloaded.UnlockGroup(group.Id, "My-Brain-Only-Secret-2026!");

		Assert.True(reloaded.HasActiveSessionKey);
		Assert.Equal(3, items.Count);
		Assert.Equal("  SuperSecret\tP@ssword!\nLine2  ", items[0].Payload.Value);
		Assert.Equal(["1111-2222", " 3333-4444 "], items[1].Payload.Values);
		Assert.Equal(" user_001 ", items[2].Payload.Fields![0].Value);
		Assert.Equal("pass:001\t!", items[2].Payload.Fields![1].Value);
		Assert.Equal("重要备份", items[2].Payload.Note);

		// 活跃会话期内可直接新增与编辑，锁定后立刻拒绝
		EncryptedSecretItem added = reloaded.AddItem(group.Id, new SecretPayload {
			Label = "会话期新增",
			Kind = SecretItemKind.Single,
			Value = "session-value"
		});
		reloaded.UpdateItem(group.Id, added.Id, new SecretPayload {
			Label = "会话期修改",
			Kind = SecretItemKind.Single,
			Value = "session-value-updated"
		});

		reloaded.LockSession();
		Assert.False(reloaded.HasActiveSessionKey);
		Assert.Throws<InvalidOperationException>(() => reloaded.AddItem(group.Id, new SecretPayload {
			Label = "已锁定拒绝",
			Kind = SecretItemKind.Single,
			Value = "denied"
		}));

		List<DecryptedSecretItem> after_lock = reloaded.UnlockGroup(group.Id, "My-Brain-Only-Secret-2026!");
		Assert.Equal(4, after_lock.Count);
		Assert.Equal("session-value-updated", after_lock[3].Payload.Value);

		// 验证只读全量还原服务
		RecoveredVaultExport exported = VaultRecoveryService.DecryptVaultFile(path, "My-Brain-Only-Secret-2026!");
		Assert.Equal(2, exported.SourceVersion);
		Assert.Single(exported.Groups);
		Assert.Equal(4, exported.Groups[0].Items.Count);
		Assert.Equal("session-value-updated", exported.Groups[0].Items[3].Value);
	}

	[Fact]
	public void WrongPassphrase_ThrowsInvalidMasterPasswordException() {
		string path = NewVaultPath();
		using var service = new VaultService();
		service.InitializeNewVault(path, "CorrectPassphrase!", memory_kb: 8192, iterations: 1);
		VaultGroup group = service.AddGroup("Github");
		service.AddItem(group.Id, new SecretPayload { Label = "Token", Kind = SecretItemKind.Single, Value = "ghp_xxx" }, "CorrectPassphrase!");

		Assert.Throws<InvalidMasterPasswordException>(() =>
			service.UnlockGroup(group.Id, "WrongPassphrase!"));
		Assert.False(service.VerifyMasterPassphrase("WrongPassphrase!"));
		Assert.True(service.VerifyMasterPassphrase("CorrectPassphrase!"));
	}

	[Fact]
	public void MovingEncryptedItemAcrossGroups_FailsAadVerification() {
		string path = NewVaultPath();
		using var service = new VaultService();
		service.InitializeNewVault(path, "MasterKey123", memory_kb: 8192, iterations: 1);

		VaultGroup group_a = service.AddGroup("GroupA");
		VaultGroup group_b = service.AddGroup("GroupB");
		service.AddItem(group_a.Id, new SecretPayload { Label = "Secret", Kind = SecretItemKind.Single, Value = "top-secret" }, "MasterKey123");

		VaultDocument doc = VaultStorage.Load(path);
		EncryptedSecretItem stolen_item = doc.Groups[0].Items[0];
		doc.Groups[1].Items.Add(stolen_item);
		VaultStorage.SaveAtomic(path, doc);

		using var tampered = new VaultService();
		tampered.LoadVault(path);

		Assert.ThrowsAny<CryptographicException>(() =>
			tampered.UnlockGroup(group_b.Id, "MasterKey123"));
	}

	[Fact]
	public void ChangeMasterPassphrase_RewrapsMasterKeyWithoutReencryptingItems() {
		string path = NewVaultPath();
		using var service = new VaultService();
		service.InitializeNewVault(path, "OldPassphrase", memory_kb: 8192, iterations: 1);
		VaultGroup group = service.AddGroup("Windows");
		service.AddItem(group.Id, new SecretPayload { Label = "Key", Kind = SecretItemKind.Single, Value = "XXXXX-YYYYY" }, "OldPassphrase");

		VaultDocument before = VaultStorage.Load(path);
		string original_item_cipher = before.Groups[0].Items[0].Crypto.Ciphertext;
		string original_item_salt = before.Groups[0].Items[0].Crypto.Salt;

		service.ChangeMasterPassphrase("OldPassphrase", "NewStrongerPassphrase");

		VaultDocument after = VaultStorage.Load(path);
		Assert.Equal(original_item_cipher, after.Groups[0].Items[0].Crypto.Ciphertext);
		Assert.Equal(original_item_salt, after.Groups[0].Items[0].Crypto.Salt);
		Assert.NotEqual(before.Kdf.Salt, after.Kdf.Salt);
		Assert.NotEqual(before.EncryptedMasterKey.Ciphertext, after.EncryptedMasterKey.Ciphertext);

		Assert.Throws<InvalidMasterPasswordException>(() => service.UnlockGroup(group.Id, "OldPassphrase"));

		List<DecryptedSecretItem> items = service.UnlockGroup(group.Id, "NewStrongerPassphrase");
		Assert.Single(items);
		Assert.Equal("XXXXX-YYYYY", items[0].Payload.Value);
	}

	[Fact]
	public void LegacyJsonImporter_ParsesSingleCodeListAndKeyValue() {
		const string LEGACY_JSON = """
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
		using var service = new VaultService();
		service.InitializeNewVault(path, "BrainPass", memory_kb: 8192, iterations: 1);

		LegacyImportResult result = service.ImportLegacyJsonContent(LEGACY_JSON, "BrainPass");

		Assert.Equal(3, result.GroupsAdded);
		Assert.Equal(0, result.GroupsMerged);
		Assert.Equal(3, result.ItemsImported);

		VaultGroup bang_group = service.Groups.Single(group => group.Title == "BanG Dream");
		List<DecryptedSecretItem> bang_items = service.UnlockGroup(bang_group.Id, "BrainPass");
		Assert.Equal(SecretItemKind.KeyValue, bang_items[0].Payload.Kind);
		Assert.Equal("id_tw", bang_items[0].Payload.Fields![0].Value);

		VaultGroup gh_group = service.Groups.Single(group => group.Title == "Github");
		List<DecryptedSecretItem> gh_items = service.UnlockGroup(gh_group.Id, "BrainPass");
		Assert.Equal(SecretItemKind.CodeList, gh_items[0].Payload.Kind);
		Assert.Equal(["code-1", "code-2"], gh_items[0].Payload.Values);

		VaultGroup ts_group = service.Groups.Single(group => group.Title == "Teamspeak");
		List<DecryptedSecretItem> ts_items = service.UnlockGroup(ts_group.Id, "BrainPass");
		Assert.Equal(SecretItemKind.Single, ts_items[0].Payload.Kind);
		Assert.Equal("root_pw", ts_items[0].Payload.Value);
	}

	[Fact]
	public void InitializeNewVault_WhenCorruptedFileAndGoodBackupExist_RefusesOverwriteAndPreservesBoth() {
		string path = NewVaultPath();
		string bak_path = $"{path}.bak";

		const string CORRUPTED_PRIMARY = "{ broken json";
		const string PRECIOUS_BACKUP = "GOOD_BACKUP_CONTENT_DO_NOT_TOUCH";
		File.WriteAllText(path, CORRUPTED_PRIMARY);
		File.WriteAllText(bak_path, PRECIOUS_BACKUP);

		using var service = new VaultService();
		Assert.Throws<IOException>(() =>
			service.InitializeNewVault(path, "NewMasterPass!", memory_kb: 8192, iterations: 1));

		Assert.Equal(CORRUPTED_PRIMARY, File.ReadAllText(path));
		Assert.Equal(PRECIOUS_BACKUP, File.ReadAllText(bak_path));
		Assert.False(service.IsLoaded);
	}

	[Fact]
	public void SaveAtomic_WithFailIfExists_RejectsIfFileAppearsMidCreation() {
		string path = NewVaultPath();
		using var setup = new VaultService();
		setup.InitializeNewVault(path, "Pass123", memory_kb: 8192, iterations: 1);
		VaultDocument doc = VaultStorage.Load(path);

		string target = NewVaultPath();
		File.WriteAllText(target, "APPEARED_CONCURRENTLY");

		Assert.Throws<IOException>(() => VaultStorage.SaveAtomic(target, doc, fail_if_exists: true));
		Assert.Equal("APPEARED_CONCURRENTLY", File.ReadAllText(target));
		Assert.False(File.Exists($"{target}.bak"));
	}

	[Fact]
	public void LoadVault_RejectsV1EmptyObjectLegacyJsonAndMissingKeys_AcceptsValidEmptyVault() {
		string valid_path = NewVaultPath();
		using var service = new VaultService();
		service.InitializeNewVault(valid_path, "ValidPass!", memory_kb: 8192, iterations: 1);

		string empty_obj_path = Path.Combine(TempDir, "empty.json");
		File.WriteAllText(empty_obj_path, "{}");

		string legacy_path = Path.Combine(TempDir, "legacy.json");
		File.WriteAllText(legacy_path, """{ "Google": { "Password": "abc" } }""");

		string missing_keys_path = Path.Combine(TempDir, "missing_keys.json");
		File.WriteAllText(missing_keys_path, """{ "version": 2, "groups": [] }""");

		string unsupported_v1_path = Path.Combine(TempDir, "v1.json");
		File.WriteAllText(unsupported_v1_path, """{ "version": 1, "kdf": {}, "groups": [] }""");

		Assert.Throws<InvalidVaultFormatException>(() => service.LoadVault(empty_obj_path));
		InvalidVaultFormatException legacy_ex = Assert.Throws<InvalidVaultFormatException>(() => service.LoadVault(legacy_path));
		Assert.True(legacy_ex.LooksLikeLegacyPlaintextJson);
		Assert.Throws<InvalidVaultFormatException>(() => service.LoadVault(missing_keys_path));
		Assert.Throws<NotSupportedException>(() => service.LoadVault(unsupported_v1_path));

		Assert.Equal(Path.GetFullPath(valid_path), service.VaultPath);
		Assert.Equal("""{ "Google": { "Password": "abc" } }""", File.ReadAllText(legacy_path));

		using var fresh = new VaultService();
		fresh.LoadVault(valid_path);
		Assert.True(fresh.IsLoaded);
		Assert.Empty(fresh.Groups);
	}

	[Fact]
	public void ChangeMasterPassphrase_WhenSaveFails_SubsequentSaveKeepsOldPassphrase() {
		string path = NewVaultPath();
		bool fail_next_save = false;

		using var service = new VaultService((target_path, doc, fail_if_exists) => {
			if (fail_next_save) {
				fail_next_save = false;
				throw new IOException("模拟磁盘写入失败");
			}
			VaultStorage.SaveAtomic(target_path, doc, fail_if_exists);
		});

		service.InitializeNewVault(path, "OldPassphrase!", memory_kb: 8192, iterations: 1);
		VaultGroup group = service.AddGroup("Google");

		fail_next_save = true;
		Assert.Throws<IOException>(() => service.ChangeMasterPassphrase("OldPassphrase!", "NewPassphrase!"));

		service.RenameGroup(group.Id, "Google Renamed");

		using var reloaded = new VaultService();
		reloaded.LoadVault(path);
		Assert.True(reloaded.VerifyMasterPassphrase("OldPassphrase!"));
		Assert.False(reloaded.VerifyMasterPassphrase("NewPassphrase!"));
		Assert.Equal("Google Renamed", reloaded.Groups.Single().Title);
	}

	[Fact]
	public void ImportLegacyJson_WhenSaveFailsAndRetried_DoesNotDuplicateItems() {
		string path = NewVaultPath();
		bool fail_next_save = false;

		using var service = new VaultService((target_path, doc, fail_if_exists) => {
			if (fail_next_save) {
				fail_next_save = false;
				throw new IOException("模拟导入写盘失败");
			}
			VaultStorage.SaveAtomic(target_path, doc, fail_if_exists);
		});

		service.InitializeNewVault(path, "BrainPass!", memory_kb: 8192, iterations: 1);
		const string LEGACY_JSON = """{ "Github": { "Token": "ghp_123" } }""";

		fail_next_save = true;
		Assert.Throws<IOException>(() => service.ImportLegacyJsonContent(LEGACY_JSON, "BrainPass!"));
		Assert.Empty(service.Groups);

		LegacyImportResult result = service.ImportLegacyJsonContent(LEGACY_JSON, "BrainPass!");
		Assert.Equal(1, result.GroupsAdded);
		Assert.Equal(1, result.ItemsImported);

		VaultGroup group = service.Groups.Single();
		List<DecryptedSecretItem> items = service.UnlockGroup(group.Id, "BrainPass!");
		Assert.Single(items);
		Assert.Equal("ghp_123", items[0].Payload.Value);
	}

	[Fact]
	public void UnlockGroupWithRecovery_WhenOneItemCorrupted_ReturnsHealthyItemsAndMarksCorrupted() {
		string path = NewVaultPath();
		using var service = new VaultService();
		service.InitializeNewVault(path, "MasterPass!", memory_kb: 8192, iterations: 1);

		VaultGroup group = service.AddGroup("Google");
		EncryptedSecretItem healthy_item = service.AddItem(group.Id, new SecretPayload { Label = "主密码", Kind = SecretItemKind.Single, Value = "good-secret" }, "MasterPass!");
		EncryptedSecretItem broken_item = service.AddItem(group.Id, new SecretPayload { Label = "恢复码", Kind = SecretItemKind.Single, Value = "will-corrupt" }, "MasterPass!");

		VaultDocument doc = VaultStorage.Load(path);
		byte[] tag_bytes = Convert.FromBase64String(doc.Groups[0].Items[1].Crypto.Tag);
		tag_bytes[0] ^= 0xFF;
		doc.Groups[0].Items[1].Crypto.Tag = Convert.ToBase64String(tag_bytes);
		VaultStorage.SaveAtomic(path, doc);
		string disk_before = File.ReadAllText(path);

		using var reloaded = new VaultService();
		reloaded.LoadVault(path);

		Assert.Throws<InvalidMasterPasswordException>(() =>
			reloaded.UnlockGroupWithRecovery(group.Id, "WrongPass!"));

		Assert.ThrowsAny<CryptographicException>(() =>
			reloaded.UnlockGroup(group.Id, "MasterPass!"));

		GroupUnlockResult recovery = reloaded.UnlockGroupWithRecovery(group.Id, "MasterPass!");
		Assert.True(recovery.HasCorruptedItems);
		Assert.False(reloaded.HasActiveSessionKey);
		Assert.Single(recovery.Items);
		Assert.Equal(healthy_item.Id, recovery.Items[0].Id);
		Assert.Equal("good-secret", recovery.Items[0].Payload.Value);

		Assert.Single(recovery.CorruptedItems);
		Assert.Equal(broken_item.Id, recovery.CorruptedItems[0].ItemId);
		Assert.Equal(disk_before, File.ReadAllText(path));
	}
}
