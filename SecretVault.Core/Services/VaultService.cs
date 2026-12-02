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
}

public sealed class VaultService {
	private readonly Lock SyncRoot = new();
	private readonly Action<string, VaultDocument, bool> SaveAction;

	private VaultDocument? Document;
	private string? CurrentVaultPath;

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

	public IReadOnlyList<VaultGroup> Groups {
		get {
			lock (SyncRoot) {
				return Document?.Groups.ToList() ?? [];
			}
		}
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
		(byte[] pub_spki, byte[] priv_pkcs8) = VaultCrypto.GenerateKeyPair();
		byte[]? kek = null;

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, kdf);
			EncryptedBlob encrypted_private_key = VaultCrypto.EncryptPrivateKey(priv_pkcs8, kek, VaultDocument.CURRENT_VERSION);

			var doc = new VaultDocument {
				Version = VaultDocument.CURRENT_VERSION,
				Kdf = kdf,
				PublicKey = Convert.ToBase64String(pub_spki),
				EncryptedPrivateKey = encrypted_private_key,
				Groups = []
			};

			lock (SyncRoot) {
				SaveAction(full_path, doc, true);
				Document = doc;
				CurrentVaultPath = full_path;
			}
		}
		finally {
			CryptographicOperations.ZeroMemory(priv_pkcs8);
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
		}
	}

	public void LoadVault(string file_path) {
		VaultDocument loaded = VaultStorage.Load(file_path);
		lock (SyncRoot) {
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
	/// 使用本地明文公钥加密新增二级词条，无需主口令。
	/// </summary>
	public EncryptedSecretItem AddItem(string group_id, SecretPayload payload) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);
			VaultGroup group = FindGroup(candidate, group_id);
			byte[] pub_spki = Convert.FromBase64String(candidate.PublicKey);

			string item_id = Guid.NewGuid().ToString("D");
			ItemCryptoEnvelope envelope = VaultCrypto.EncryptItemPayload(payload, pub_spki, group.Id, item_id, candidate.Version);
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
	}

	/// <summary>
	/// 使用本地明文公钥重新生成临时密钥加密更新二级词条。
	/// </summary>
	public void UpdateItem(string group_id, string item_id, SecretPayload payload) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);
			VaultGroup group = FindGroup(candidate, group_id);
			EncryptedSecretItem existing = group.Items.FirstOrDefault(item => item.Id == item_id)
				?? throw new KeyNotFoundException($"找不到二级词条: {item_id}");

			byte[] pub_spki = Convert.FromBase64String(candidate.PublicKey);
			DateTimeOffset now = DateTimeOffset.UtcNow;

			existing.Crypto = VaultCrypto.EncryptItemPayload(payload, pub_spki, group.Id, item_id, candidate.Version);
			existing.UpdatedAt = now;
			group.UpdatedAt = now;
			CommitNoLock(candidate);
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
	/// 严格模式解锁：组内所有记录均必须通过完整性校验，否则抛出异常。
	/// </summary>
	public List<DecryptedSecretItem> UnlockGroup(string group_id, ReadOnlySpan<char> master_passphrase) {
		GroupUnlockResult result = UnlockGroupCore(group_id, master_passphrase, allow_partial_recovery: false);
		return result.Items;
	}

	/// <summary>
	/// 支持只读恢复的解锁：严格校验主口令与私钥；若单条记录损坏，返回所有完好记录及损坏明细，不阻断整个分组。
	/// </summary>
	public GroupUnlockResult UnlockGroupWithRecovery(string group_id, ReadOnlySpan<char> master_passphrase) {
		return UnlockGroupCore(group_id, master_passphrase, allow_partial_recovery: true);
	}

	private GroupUnlockResult UnlockGroupCore(string group_id, ReadOnlySpan<char> master_passphrase, bool allow_partial_recovery) {
		VaultDocument snapshot;
		VaultGroup group;
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			snapshot = VaultStorage.Clone(Document!);
			group = FindGroup(snapshot, group_id);
		}

		byte[]? kek = null;
		byte[]? priv_pkcs8 = null;

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, snapshot.Kdf);
			priv_pkcs8 = VaultCrypto.DecryptPrivateKey(snapshot.EncryptedPrivateKey, kek, snapshot.Version);

			using var ecdh_private = ECDiffieHellman.Create();
			ecdh_private.ImportPkcs8PrivateKey(priv_pkcs8, out _);

			var decrypted = new List<DecryptedSecretItem>(group.Items.Count);
			var corrupted = new List<CorruptedSecretItemInfo>();

			foreach (EncryptedSecretItem item in group.Items) {
				try {
					SecretPayload payload = VaultCrypto.DecryptItemPayload(
						item.Crypto,
						ecdh_private,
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

			return new GroupUnlockResult {
				Items = decrypted,
				CorruptedItems = corrupted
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
		byte[]? priv_pkcs8 = null;

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, snapshot.Kdf);
			priv_pkcs8 = VaultCrypto.DecryptPrivateKey(snapshot.EncryptedPrivateKey, kek, snapshot.Version);
			return true;
		}
		catch (InvalidMasterPasswordException) {
			return false;
		}
		finally {
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
			if (priv_pkcs8 is not null) CryptographicOperations.ZeroMemory(priv_pkcs8);
		}
	}

	/// <summary>
	/// 修改主口令：在独立副本上重新封装私钥，写盘成功后再原子切换内存状态。
	/// 整个过程在锁内串行执行，防止与其他写入交错导致旧口令被意外提交或丢失。
	/// </summary>
	public void ChangeMasterPassphrase(ReadOnlySpan<char> old_passphrase, ReadOnlySpan<char> new_passphrase) {
		if (new_passphrase.IsEmpty) {
			throw new ArgumentException("新主口令不能为空。", nameof(new_passphrase));
		}

		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);

			byte[]? old_kek = null;
			byte[]? new_kek = null;
			byte[]? priv_pkcs8 = null;

			try {
				old_kek = VaultCrypto.DeriveMasterKek(old_passphrase, candidate.Kdf);
				priv_pkcs8 = VaultCrypto.DecryptPrivateKey(candidate.EncryptedPrivateKey, old_kek, candidate.Version);

				KdfParameters new_kdf = VaultCrypto.CreateDefaultKdfParameters(
					candidate.Kdf.MemoryKb,
					candidate.Kdf.Iterations,
					candidate.Kdf.Parallelism);

				new_kek = VaultCrypto.DeriveMasterKek(new_passphrase, new_kdf);
				EncryptedBlob new_encrypted_priv = VaultCrypto.EncryptPrivateKey(priv_pkcs8, new_kek, candidate.Version);

				candidate.Kdf = new_kdf;
				candidate.EncryptedPrivateKey = new_encrypted_priv;

				CommitNoLock(candidate);
			}
			finally {
				if (old_kek is not null) CryptographicOperations.ZeroMemory(old_kek);
				if (new_kek is not null) CryptographicOperations.ZeroMemory(new_kek);
				if (priv_pkcs8 is not null) CryptographicOperations.ZeroMemory(priv_pkcs8);
			}
		}
	}

	/// <summary>
	/// 导入旧明文 JSON，全程仅使用本地公钥加密，无需输入主口令。
	/// 在独立副本上完成全部导入并写盘成功后再提交内存，失败重试不会产生重复记录。
	/// </summary>
	public LegacyImportResult ImportLegacyJson(string legacy_json_path) {
		string json_content = File.ReadAllText(legacy_json_path);
		return ImportLegacyJsonContent(json_content);
	}

	public LegacyImportResult ImportLegacyJsonContent(string json_content) {
		List<LegacyImportGroup> parsed_groups = LegacyJsonImporter.Parse(json_content);

		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument candidate = VaultStorage.Clone(Document!);
			byte[] pub_spki = Convert.FromBase64String(candidate.PublicKey);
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
					ItemCryptoEnvelope envelope = VaultCrypto.EncryptItemPayload(payload, pub_spki, target_group.Id, item_id, candidate.Version);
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
	}

	public string ExportPublicKeyPem() {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			byte[] spki = Convert.FromBase64String(Document!.PublicKey);
			return PemEncoding.WriteString("PUBLIC KEY", spki);
		}
	}

	public void ExportVaultCopy(string destination_path) {
		lock (SyncRoot) {
			EnsureLoadedNoLock();
			VaultDocument snapshot = VaultStorage.Clone(Document!);
			SaveAction(destination_path, snapshot, false);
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

	private void CommitNoLock(VaultDocument candidate) {
		SaveAction(CurrentVaultPath!, candidate, false);
		Document = candidate;
	}
}
