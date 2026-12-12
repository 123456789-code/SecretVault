using System.Security.Cryptography;
using System.Text.Json;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Storage;

namespace SecretVault.Core.Services;

public sealed class CorruptedSecretItemInfo {
	public string ItemId { get; init; } = string.Empty;
	public DateTimeOffset UpdatedAt { get; init; }
	public string ErrorMessage { get; init; } = string.Empty;
}

public sealed class GroupUnlockResult {
	public List<DecryptedSecretItem> Items { get; init; } = [];
	public List<CorruptedSecretItemInfo> CorruptedItems { get; init; } = [];
	public bool HasCorruptedItems => CorruptedItems.Count > 0;
	public bool MigratedFromV1 { get; init; }
	public string? MigrationBackupPath { get; init; }
}

public sealed class VaultMigrationResult {
	public bool Migrated { get; init; }
	public string? BackupFilePath { get; init; }
	public int GroupsMigrated { get; init; }
	public int ItemsMigrated { get; init; }
}

public sealed class VaultService : IDisposable {
	private readonly Lock SyncRoot = new();
	private readonly Action<string, VaultDocument, bool> SaveAction;

	private VaultDocument? Document;
	private string? CurrentVaultPath;
	private byte[]? ActiveMasterKey;

	public VaultService(Action<string, VaultDocument, bool>? save_action = null) {
		SaveAction = save_action ?? VaultStorage.SaveAtomic;
	}

	public bool IsLoaded {
		get {
			lock (SyncRoot) {
				return (Document is not null) && !string.IsNullOrWhiteSpace(CurrentVaultPath);
			}
		}
	}

	public string? VaultPath {
		get {
			lock (SyncRoot) {
				return CurrentVaultPath;
			}
		}
	}

	public int VaultVersion {
		get {
			lock (SyncRoot) {
				return Document?.Version ?? 0;
			}
		}
	}

	public bool NeedsMigration {
		get {
			lock (SyncRoot) {
				return (Document is not null) && (Document.Version == VaultDocument.VERSION_1);
			}
		}
	}

	public bool HasActiveSessionKey {
		get {
			lock (SyncRoot) {
				return ActiveMasterKey is not null;
			}
		}
	}

	public IReadOnlyList<VaultGroup> Groups {
		get {
			lock (SyncRoot) {
				return Document?.Groups.ToList() ?? [];
			}
		}
	}

	/// <summary>
	/// 锁定当前会话并立即擦除内存中缓存的库级主密钥（VMK）。
	/// </summary>
	public void LockSession() {
		lock (SyncRoot) {
			ClearActiveMasterKeyNoLock();
		}
	}

	public void Dispose() {
		LockSession();
	}

	public void InitializeNewVault(
		string file_path,
		ReadOnlySpan<char> master_passphrase,
		int memory_kb = 65536,
		int iterations = 3,
		int parallelism = 1) {
		if (master_passphrase.IsEmpty) {
			throw new ArgumentException("主口令不能为空。", nameof(master_passphrase));
		}

		string full_path = Path.GetFullPath(file_path);
		if (File.Exists(full_path)) {
			throw new IOException($"目标路径已存在文件，拒绝覆盖新建：{full_path}");
		}

		KdfParameters kdf = VaultCrypto.CreateDefaultKdfParameters(memory_kb, iterations, parallelism);
		byte[]? vmk = null;
		byte[]? kek = null;

		try {
			vmk = VaultCrypto.GenerateMasterKey();
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, kdf);
			EncryptedBlob encrypted_master_key = VaultCrypto.EncryptMasterKey(vmk, kek, VaultDocument.CURRENT_VERSION);

			var doc = new VaultDocument {
				Version = VaultDocument.CURRENT_VERSION,
				Kdf = kdf,
				EncryptedMasterKey = encrypted_master_key,
				Groups = []
			};

			lock (SyncRoot) {
				ClearActiveMasterKeyNoLock();
				SaveAction(full_path, doc, true);
				Document = doc;
				CurrentVaultPath = full_path;
			}
		}
		finally {
			if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
		}
	}

	public void LoadVault(string file_path) {
		VaultDocument loaded = VaultStorage.Load(file_path);
		lock (SyncRoot) {
			ClearActiveMasterKeyNoLock();
			Document = loaded;
			CurrentVaultPath = Path.GetFullPath(file_path);
		}
	}

	public VaultGroup AddGroup(string title) {
		string trimmed = title.Trim();
		if (string.IsNullOrEmpty(trimmed)) {
			throw new ArgumentException("一级词条标题不能为空。", nameof(title));
		}

		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);
			var group = new VaultGroup {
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

	public void RenameGroup(string group_id, string new_title) {
		string trimmed = new_title.Trim();
		if (string.IsNullOrEmpty(trimmed)) {
			throw new ArgumentException("一级词条标题不能为空。", nameof(new_title));
		}

		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);
			VaultGroup group = FindGroup(candidate, group_id);
			group.Title = trimmed;
			group.UpdatedAt = DateTimeOffset.UtcNow;

			CommitNoLock(candidate);
		}
	}

	public void DeleteGroup(string group_id) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);
			int removed = candidate.Groups.RemoveAll(group => group.Id == group_id);
			if (removed > 0) {
				CommitNoLock(candidate);
			}
		}
	}

	/// <summary>
	/// 使用当前活跃会话的 VMK 加密新增二级词条（需先解锁会话）。
	/// </summary>
	public EncryptedSecretItem AddItem(string group_id, SecretPayload payload) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			EnsureV2SessionKeyNoLock();
			return AddItemWithMasterKeyNoLock(group_id, payload, ActiveMasterKey!);
		}
	}

	/// <summary>
	/// 使用主口令临时解出 VMK 加密新增二级词条（完成后立即擦除临时密钥）。
	/// </summary>
	public EncryptedSecretItem AddItem(string group_id, SecretPayload payload, ReadOnlySpan<char> master_passphrase) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			EnsureMigratedToV2NoLock(master_passphrase);

			byte[]? kek = null;
			byte[]? vmk = null;
			try {
				kek = VaultCrypto.DeriveMasterKek(master_passphrase, Document!.Kdf);
				vmk = VaultCrypto.DecryptMasterKey(Document.EncryptedMasterKey!, kek, Document.Version);
				return AddItemWithMasterKeyNoLock(group_id, payload, vmk);
			}
			finally {
				if (kek is not null) CryptographicOperations.ZeroMemory(kek);
				if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
			}
		}
	}

	/// <summary>
	/// 使用当前活跃会话的 VMK 重新生成随机 Salt 与 Nonce 加密更新二级词条。
	/// </summary>
	public void UpdateItem(string group_id, string item_id, SecretPayload payload) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			EnsureV2SessionKeyNoLock();
			UpdateItemWithMasterKeyNoLock(group_id, item_id, payload, ActiveMasterKey!);
		}
	}

	/// <summary>
	/// 使用主口令临时解出 VMK 加密更新二级词条（完成后立即擦除临时密钥）。
	/// </summary>
	public void UpdateItem(string group_id, string item_id, SecretPayload payload, ReadOnlySpan<char> master_passphrase) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			EnsureMigratedToV2NoLock(master_passphrase);

			byte[]? kek = null;
			byte[]? vmk = null;
			try {
				kek = VaultCrypto.DeriveMasterKek(master_passphrase, Document!.Kdf);
				vmk = VaultCrypto.DecryptMasterKey(Document.EncryptedMasterKey!, kek, Document.Version);
				UpdateItemWithMasterKeyNoLock(group_id, item_id, payload, vmk);
			}
			finally {
				if (kek is not null) CryptographicOperations.ZeroMemory(kek);
				if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
			}
		}
	}

	public void DeleteItem(string group_id, string item_id) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);
			VaultGroup group = FindGroup(candidate, group_id);
			int removed = group.Items.RemoveAll(item => item.Id == item_id);
			if (removed > 0) {
				group.UpdatedAt = DateTimeOffset.UtcNow;
				CommitNoLock(candidate);
			}
		}
	}

	/// <summary>
	/// 将 v1 加密库无损迁移至 v2 纯对称后量子加密格式：
	/// 1. 强制先在同目录落盘备份 vault.v1.bak.&lt;timestamp&gt;.json；
	/// 2. 内存中解出全部词条明文；
	/// 3. 生成全新 32B VMK 与 KDF Salt 按 v2 协议重加密；
	/// 4. 先写 .tmp 并执行完整自检解密校验，全部通过后再原子替换正式库文件。
	/// </summary>
	public VaultMigrationResult MigrateV1ToV2(ReadOnlySpan<char> master_passphrase) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			return MigrateV1ToV2NoLock(master_passphrase);
		}
	}

	/// <summary>
	/// 严格模式解锁：组内所有记录均必须通过完整性校验，否则抛出异常。
	/// 若当前为 v1 加密库，会自动先落盘备份并无损迁移至 v2。
	/// </summary>
	public List<DecryptedSecretItem> UnlockGroup(string group_id, ReadOnlySpan<char> master_passphrase) {
		GroupUnlockResult result = UnlockGroupCore(group_id, master_passphrase, allow_partial_recovery: false);
		return result.Items;
	}

	/// <summary>
	/// 支持只读恢复的解锁：严格校验主口令；若单条记录损坏，返回所有完好记录及损坏明细，不阻断整个分组。
	/// 若当前为完好的 v1 加密库，会自动落盘备份并无损迁移至 v2；若 v1 存在损坏记录，则保持原文件不变并以只读恢复模式返回。
	/// </summary>
	public GroupUnlockResult UnlockGroupWithRecovery(string group_id, ReadOnlySpan<char> master_passphrase) {
		return UnlockGroupCore(group_id, master_passphrase, allow_partial_recovery: true);
	}

	private GroupUnlockResult UnlockGroupCore(string group_id, ReadOnlySpan<char> master_passphrase, bool allow_partial_recovery) {
		VaultDocument snapshot;
		VaultGroup group;
		bool migrated_from_v1 = false;
		string? migration_backup_path = null;

		lock (SyncRoot) {
			EnsureLoadedNoLock();
			FindGroup(Document!, group_id);

			if (Document!.Version == VaultDocument.VERSION_1) {
				try {
					VaultMigrationResult migration = MigrateV1ToV2NoLock(master_passphrase);
					migrated_from_v1 = migration.Migrated;
					migration_backup_path = migration.BackupFilePath;
				}
				catch (InvalidMasterPasswordException) {
					throw;
				}
				catch (Exception ex) when (allow_partial_recovery && (ex is CryptographicException or FormatException or JsonException)) {
					// v1 库存在损坏词条导致无法完整迁移时，回退到只读恢复模式，绝不改动原 v1 文件
					return UnlockV1GroupReadOnlyRecovery(VaultStorage.Clone(Document!), group_id, master_passphrase);
				}
			}

			snapshot = VaultStorage.Clone(Document!);
			group = FindGroup(snapshot, group_id);
		}

		byte[]? kek = null;
		byte[]? vmk = null;

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, snapshot.Kdf);
			vmk = VaultCrypto.DecryptMasterKey(snapshot.EncryptedMasterKey!, kek, snapshot.Version);

			var decrypted = new List<DecryptedSecretItem>(group.Items.Count);
			var corrupted = new List<CorruptedSecretItemInfo>();

			foreach (EncryptedSecretItem item in group.Items) {
				try {
					SecretPayload payload = VaultCrypto.DecryptItemPayload(
						item.Crypto,
						vmk,
						group.Id,
						item.Id,
						snapshot.Version);

					decrypted.Add(new DecryptedSecretItem {
						Id = item.Id,
						UpdatedAt = item.UpdatedAt,
						Payload = payload
					});
				}
				catch (Exception ex) when (allow_partial_recovery && (ex is CryptographicException or FormatException or JsonException)) {
					corrupted.Add(new CorruptedSecretItemInfo {
						ItemId = item.Id,
						UpdatedAt = item.UpdatedAt,
						ErrorMessage = ex.Message
					});
				}
			}

			if (corrupted.Count == 0) {
				lock (SyncRoot) {
					SetActiveMasterKeyNoLock(vmk);
				}
			}
			else {
				LockSession();
			}

			return new GroupUnlockResult {
				Items = decrypted,
				CorruptedItems = corrupted,
				MigratedFromV1 = migrated_from_v1,
				MigrationBackupPath = migration_backup_path
			};
		}
		finally {
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
			if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
		}
	}

	private GroupUnlockResult UnlockV1GroupReadOnlyRecovery(VaultDocument snapshot, string group_id, ReadOnlySpan<char> master_passphrase) {
		VaultGroup group = FindGroup(snapshot, group_id);
		byte[]? kek = null;
		byte[]? priv_pkcs8 = null;

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, snapshot.Kdf);
			priv_pkcs8 = VaultCrypto.DecryptPrivateKeyV1(snapshot.EncryptedPrivateKey!, kek);

			using var ecdh_private = ECDiffieHellman.Create();
			ecdh_private.ImportPkcs8PrivateKey(priv_pkcs8, out _);

			var decrypted = new List<DecryptedSecretItem>(group.Items.Count);
			var corrupted = new List<CorruptedSecretItemInfo>();

			foreach (EncryptedSecretItem item in group.Items) {
				try {
					SecretPayload payload = VaultCrypto.DecryptItemPayloadV1(
						item.Crypto,
						ecdh_private,
						group.Id,
						item.Id);

					decrypted.Add(new DecryptedSecretItem {
						Id = item.Id,
						UpdatedAt = item.UpdatedAt,
						Payload = payload
					});
				}
				catch (Exception ex) when (ex is CryptographicException or FormatException or JsonException) {
					corrupted.Add(new CorruptedSecretItemInfo {
						ItemId = item.Id,
						UpdatedAt = item.UpdatedAt,
						ErrorMessage = ex.Message
					});
				}
			}

			LockSession();
			return new GroupUnlockResult {
				Items = decrypted,
				CorruptedItems = corrupted,
				MigratedFromV1 = false
			};
		}
		finally {
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
			if (priv_pkcs8 is not null) CryptographicOperations.ZeroMemory(priv_pkcs8);
		}
	}

	public bool VerifyMasterPassphrase(ReadOnlySpan<char> master_passphrase) {
		VaultDocument snapshot;
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			snapshot = VaultStorage.Clone(Document!);
		}

		byte[]? kek = null;
		byte[]? secret_key = null;

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, snapshot.Kdf);
			secret_key = (snapshot.Version == VaultDocument.VERSION_1)
				? VaultCrypto.DecryptPrivateKeyV1(snapshot.EncryptedPrivateKey!, kek)
				: VaultCrypto.DecryptMasterKey(snapshot.EncryptedMasterKey!, kek, snapshot.Version);
			return true;
		}
		catch (InvalidMasterPasswordException) {
			return false;
		}
		finally {
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
			if (secret_key is not null) CryptographicOperations.ZeroMemory(secret_key);
		}
	}

	/// <summary>
	/// 修改主口令：在独立副本上重新封装库级主密钥（VMK），不改动任何已加密词条，写盘成功后再原子切换内存状态。
	/// 若当前为 v1 库，会先自动备份并无损迁移至 v2，再更新为新主口令。
	/// </summary>
	public void ChangeMasterPassphrase(ReadOnlySpan<char> old_passphrase, ReadOnlySpan<char> new_passphrase) {
		if (new_passphrase.IsEmpty) {
			throw new ArgumentException("新主口令不能为空。", nameof(new_passphrase));
		}

		lock (SyncRoot) {
			EnsureLoadedNoLock();
			EnsureMigratedToV2NoLock(old_passphrase);

			VaultDocument candidate = VaultStorage.Clone(Document!);

			byte[]? old_kek = null;
			byte[]? new_kek = null;
			byte[]? vmk = null;

			try {
				old_kek = VaultCrypto.DeriveMasterKek(old_passphrase, candidate.Kdf);
				vmk = VaultCrypto.DecryptMasterKey(candidate.EncryptedMasterKey!, old_kek, candidate.Version);

				KdfParameters new_kdf = VaultCrypto.CreateDefaultKdfParameters(
					candidate.Kdf.MemoryKb,
					candidate.Kdf.Iterations,
					candidate.Kdf.Parallelism);

				new_kek = VaultCrypto.DeriveMasterKek(new_passphrase, new_kdf);
				EncryptedBlob new_encrypted_master_key = VaultCrypto.EncryptMasterKey(vmk, new_kek, candidate.Version);

				candidate.Kdf = new_kdf;
				candidate.EncryptedMasterKey = new_encrypted_master_key;

				CommitNoLock(candidate);
				ClearActiveMasterKeyNoLock();
			}
			finally {
				if (old_kek is not null) CryptographicOperations.ZeroMemory(old_kek);
				if (new_kek is not null) CryptographicOperations.ZeroMemory(new_kek);
				if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
			}
		}
	}

	/// <summary>
	/// 导入旧明文 JSON，需要验证主口令以获取 VMK 对词条执行 v2 对称加密。
	/// 在独立副本上完成全部导入并写盘成功后再提交内存，失败重试不会产生重复记录。
	/// </summary>
	public LegacyImportResult ImportLegacyJson(string legacy_json_path, ReadOnlySpan<char> master_passphrase) {
		string json_content = File.ReadAllText(legacy_json_path);
		return ImportLegacyJsonContent(json_content, master_passphrase);
	}

	public LegacyImportResult ImportLegacyJsonContent(string json_content, ReadOnlySpan<char> master_passphrase) {
		List<LegacyImportGroup> parsed_groups = LegacyJsonImporter.Parse(json_content);

		lock (SyncRoot) {
			EnsureLoadedNoLock();
			EnsureMigratedToV2NoLock(master_passphrase);

			VaultDocument candidate = VaultStorage.Clone(Document!);
			byte[]? kek = null;
			byte[]? vmk = null;

			try {
				kek = VaultCrypto.DeriveMasterKek(master_passphrase, candidate.Kdf);
				vmk = VaultCrypto.DecryptMasterKey(candidate.EncryptedMasterKey!, kek, candidate.Version);

				DateTimeOffset now = DateTimeOffset.UtcNow;
				int groups_added = 0;
				int groups_merged = 0;
				int items_imported = 0;

				foreach (LegacyImportGroup parsed in parsed_groups) {
					VaultGroup? existing_group = candidate.Groups.FirstOrDefault(
						group => string.Equals(group.Title, parsed.Title, StringComparison.OrdinalIgnoreCase));

					VaultGroup target_group;
					if (existing_group is null) {
						target_group = new VaultGroup {
							Id = Guid.NewGuid().ToString("D"),
							Title = parsed.Title,
							UpdatedAt = now,
							Items = []
						};
						candidate.Groups.Add(target_group);
						groups_added++;
					}
					else {
						target_group = existing_group;
						target_group.UpdatedAt = now;
						groups_merged++;
					}

					foreach (SecretPayload payload in parsed.Items) {
						string item_id = Guid.NewGuid().ToString("D");
						ItemCryptoEnvelope envelope = VaultCrypto.EncryptItemPayload(payload, vmk, target_group.Id, item_id, candidate.Version);
						target_group.Items.Add(new EncryptedSecretItem {
							Id = item_id,
							UpdatedAt = now,
							Crypto = envelope
						});
						items_imported++;
					}
				}

				CommitNoLock(candidate);
				return new LegacyImportResult {
					GroupsAdded = groups_added,
					GroupsMerged = groups_merged,
					ItemsImported = items_imported
				};
			}
			finally {
				if (kek is not null) CryptographicOperations.ZeroMemory(kek);
				if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
			}
		}
	}

	public void ExportVaultCopy(string destination_path) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument snapshot = VaultStorage.Clone(Document!);
			SaveAction(destination_path, snapshot, false);
		}
	}

	private EncryptedSecretItem AddItemWithMasterKeyNoLock(string group_id, SecretPayload payload, ReadOnlySpan<byte> vmk) {
		VaultDocument candidate = VaultStorage.Clone(Document!);
		VaultGroup group = FindGroup(candidate, group_id);

		string item_id = Guid.NewGuid().ToString("D");
		ItemCryptoEnvelope envelope = VaultCrypto.EncryptItemPayload(payload, vmk, group.Id, item_id, candidate.Version);
		DateTimeOffset now = DateTimeOffset.UtcNow;

		var encrypted_item = new EncryptedSecretItem {
			Id = item_id,
			UpdatedAt = now,
			Crypto = envelope
		};

		group.Items.Add(encrypted_item);
		group.UpdatedAt = now;
		CommitNoLock(candidate);
		return encrypted_item;
	}

	private void UpdateItemWithMasterKeyNoLock(string group_id, string item_id, SecretPayload payload, ReadOnlySpan<byte> vmk) {
		VaultDocument candidate = VaultStorage.Clone(Document!);
		VaultGroup group = FindGroup(candidate, group_id);
		EncryptedSecretItem existing = group.Items.FirstOrDefault(item => item.Id == item_id)
			?? throw new KeyNotFoundException($"找不到二级词条: {item_id}");

		DateTimeOffset now = DateTimeOffset.UtcNow;
		existing.Crypto = VaultCrypto.EncryptItemPayload(payload, vmk, group.Id, item_id, candidate.Version);
		existing.UpdatedAt = now;
		group.UpdatedAt = now;
		CommitNoLock(candidate);
	}

	private void EnsureMigratedToV2NoLock(ReadOnlySpan<char> master_passphrase) {
		if (Document!.Version == VaultDocument.VERSION_1) {
			MigrateV1ToV2NoLock(master_passphrase);
		}
	}

	private VaultMigrationResult MigrateV1ToV2NoLock(ReadOnlySpan<char> master_passphrase) {
		if (Document!.Version == VaultDocument.CURRENT_VERSION) {
			return new VaultMigrationResult {
				Migrated = false
			};
		}

		if (Document.Version != VaultDocument.VERSION_1) {
			throw new NotSupportedException($"不支持从版本 {Document.Version} 迁移。");
		}

		VaultDocument v1_doc = VaultStorage.Clone(Document);
		byte[]? old_kek = null;
		byte[]? priv_pkcs8 = null;
		byte[]? new_vmk = null;
		byte[]? new_kek = null;

		try {
			// 先验证口令并解出全部明文（口令错误或存在损坏词条时，绝不落盘修改原库）
			old_kek = VaultCrypto.DeriveMasterKek(master_passphrase, v1_doc.Kdf);
			priv_pkcs8 = VaultCrypto.DecryptPrivateKeyV1(v1_doc.EncryptedPrivateKey!, old_kek);

			using var ecdh_private = ECDiffieHellman.Create();
			ecdh_private.ImportPkcs8PrivateKey(priv_pkcs8, out _);

			var decrypted_groups = new List<(VaultGroup SourceGroup, List<(EncryptedSecretItem SourceItem, SecretPayload Payload, byte[] ExpectedPayloadBytes)> Items)>(v1_doc.Groups.Count);
			int total_items = 0;

			foreach (VaultGroup group in v1_doc.Groups) {
				var group_items = new List<(EncryptedSecretItem, SecretPayload, byte[])>(group.Items.Count);
				foreach (EncryptedSecretItem item in group.Items) {
					SecretPayload payload = VaultCrypto.DecryptItemPayloadV1(item.Crypto, ecdh_private, group.Id, item.Id);
					byte[] expected_bytes = JsonSerializer.SerializeToUtf8Bytes(payload, VaultCrypto.PayloadJsonOptions);
					group_items.Add((item, payload, expected_bytes));
					total_items++;
				}

				decrypted_groups.Add((group, group_items));
			}

			// 1. 强制先落盘备份原始 v1 文件
			string backup_path = VaultStorage.CreateVersionedMigrationBackup(CurrentVaultPath!, VaultDocument.VERSION_1);

			// 2. 生成全新 32B VMK 与全新 KDF Salt，按 v2 协议重加密所有词条与 VMK
			KdfParameters new_kdf = VaultCrypto.CreateDefaultKdfParameters(
				v1_doc.Kdf.MemoryKb,
				v1_doc.Kdf.Iterations,
				v1_doc.Kdf.Parallelism);

			new_vmk = VaultCrypto.GenerateMasterKey();
			new_kek = VaultCrypto.DeriveMasterKek(master_passphrase, new_kdf);
			EncryptedBlob encrypted_master_key = VaultCrypto.EncryptMasterKey(new_vmk, new_kek, VaultDocument.CURRENT_VERSION);

			var v2_groups = new List<VaultGroup>(decrypted_groups.Count);
			foreach ((VaultGroup source_group, var items) in decrypted_groups) {
				var v2_items = new List<EncryptedSecretItem>(items.Count);
				foreach ((EncryptedSecretItem source_item, SecretPayload payload, _) in items) {
					ItemCryptoEnvelope envelope = VaultCrypto.EncryptItemPayload(
						payload,
						new_vmk,
						source_group.Id,
						source_item.Id,
						VaultDocument.CURRENT_VERSION);

					v2_items.Add(new EncryptedSecretItem {
						Id = source_item.Id,
						UpdatedAt = source_item.UpdatedAt,
						Crypto = envelope
					});
				}

				v2_groups.Add(new VaultGroup {
					Id = source_group.Id,
					Title = source_group.Title,
					UpdatedAt = source_group.UpdatedAt,
					Items = v2_items
				});
			}

			var v2_doc = new VaultDocument {
				Version = VaultDocument.CURRENT_VERSION,
				Kdf = new_kdf,
				EncryptedMasterKey = encrypted_master_key,
				Groups = v2_groups
			};

			// 3. 原子写入：先写 .tmp，再用自检解密验证所有词条均可正确还原，通过后再原子替换正式文件
			char[] pass_copy = master_passphrase.ToArray();
			try {
				VaultStorage.SaveAtomicWithVerification(
					CurrentVaultPath!,
					v2_doc,
					tmp_path => VerifyMigratedTempFile(tmp_path, pass_copy, decrypted_groups),
					fail_if_exists: false);
			}
			finally {
				Array.Clear(pass_copy);
				foreach (var (_, items) in decrypted_groups) {
					foreach (var (_, _, expected_bytes) in items) {
						CryptographicOperations.ZeroMemory(expected_bytes);
					}
				}
			}

			Document = v2_doc;
			return new VaultMigrationResult {
				Migrated = true,
				BackupFilePath = backup_path,
				GroupsMigrated = v2_groups.Count,
				ItemsMigrated = total_items
			};
		}
		finally {
			if (old_kek is not null) CryptographicOperations.ZeroMemory(old_kek);
			if (priv_pkcs8 is not null) CryptographicOperations.ZeroMemory(priv_pkcs8);
			if (new_vmk is not null) CryptographicOperations.ZeroMemory(new_vmk);
			if (new_kek is not null) CryptographicOperations.ZeroMemory(new_kek);
		}
	}

	private static void VerifyMigratedTempFile(
		string tmp_path,
		ReadOnlySpan<char> master_passphrase,
		List<(VaultGroup SourceGroup, List<(EncryptedSecretItem SourceItem, SecretPayload Payload, byte[] ExpectedPayloadBytes)> Items)> expected_groups) {
		VaultDocument reloaded = VaultStorage.Load(tmp_path);
		if (reloaded.Version != VaultDocument.CURRENT_VERSION) {
			throw new CryptographicException($"迁移自检失败：临时文件版本异常（{reloaded.Version}）。");
		}

		if (reloaded.Groups.Count != expected_groups.Count) {
			throw new CryptographicException("迁移自检失败：分组数量与原库不一致。");
		}

		byte[]? check_kek = null;
		byte[]? check_vmk = null;
		try {
			check_kek = VaultCrypto.DeriveMasterKek(master_passphrase, reloaded.Kdf);
			check_vmk = VaultCrypto.DecryptMasterKey(reloaded.EncryptedMasterKey!, check_kek, reloaded.Version);

			for (int g = 0; g < expected_groups.Count; g++) {
				VaultGroup actual_group = reloaded.Groups[g];
				var (source_group, expected_items) = expected_groups[g];

				if (!string.Equals(actual_group.Id, source_group.Id, StringComparison.Ordinal)
					|| !string.Equals(actual_group.Title, source_group.Title, StringComparison.Ordinal)
					|| (actual_group.Items.Count != expected_items.Count)) {
					throw new CryptographicException($"迁移自检失败：分组「{source_group.Title}」元数据或词条数不一致。");
				}

				for (int i = 0; i < expected_items.Count; i++) {
					EncryptedSecretItem actual_item = actual_group.Items[i];
					var (source_item, _, expected_bytes) = expected_items[i];

					if (!string.Equals(actual_item.Id, source_item.Id, StringComparison.Ordinal)) {
						throw new CryptographicException($"迁移自检失败：词条 ID 不一致（{source_item.Id}）。");
					}

					SecretPayload actual_payload = VaultCrypto.DecryptItemPayload(
						actual_item.Crypto,
						check_vmk,
						actual_group.Id,
						actual_item.Id,
						reloaded.Version);

					byte[] actual_bytes = JsonSerializer.SerializeToUtf8Bytes(actual_payload, VaultCrypto.PayloadJsonOptions);
					try {
						if (!CryptographicOperations.FixedTimeEquals(actual_bytes, expected_bytes)) {
							throw new CryptographicException($"迁移自检失败：词条 {actual_item.Id} 还原内容与原明文不一致。");
						}
					}
					finally {
						CryptographicOperations.ZeroMemory(actual_bytes);
					}
				}
			}
		}
		finally {
			if (check_kek is not null) CryptographicOperations.ZeroMemory(check_kek);
			if (check_vmk is not null) CryptographicOperations.ZeroMemory(check_vmk);
		}
	}

	private void SetActiveMasterKeyNoLock(ReadOnlySpan<byte> vmk) {
		ClearActiveMasterKeyNoLock();
		ActiveMasterKey = vmk.ToArray();
	}

	private void ClearActiveMasterKeyNoLock() {
		if (ActiveMasterKey is not null) {
			CryptographicOperations.ZeroMemory(ActiveMasterKey);
			ActiveMasterKey = null;
		}
	}

	private static VaultGroup FindGroup(VaultDocument doc, string group_id) {
		return doc.Groups.FirstOrDefault(group => group.Id == group_id)
			?? throw new KeyNotFoundException($"找不到一级词条: {group_id}");
	}

	private void EnsureLoadedNoLock() {
		if ((Document is null) || string.IsNullOrWhiteSpace(CurrentVaultPath)) {
			throw new InvalidOperationException("尚未初始化或加载 Vault 文件。");
		}
	}

	private void EnsureV2SessionKeyNoLock() {
		if (Document!.Version != VaultDocument.CURRENT_VERSION) {
			throw new InvalidOperationException("当前加密库尚未升级至 v2 格式，请先输入主口令完成解锁与自动迁移。");
		}

		if (ActiveMasterKey is null) {
			throw new InvalidOperationException("当前会话未解锁，请先验证主口令。");
		}
	}

	private void CommitNoLock(VaultDocument candidate) {
		SaveAction(CurrentVaultPath!, candidate, false);
		Document = candidate;
	}
}
