using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;

namespace SecretVault.Core.Storage;

public sealed class InvalidVaultFormatException : Exception {
	public bool LooksLikeLegacyPlaintextJson { get; }

	public InvalidVaultFormatException(string message, bool looks_like_legacy_plaintext_json = false, Exception? inner = null)
		: base(message, inner) {
		LooksLikeLegacyPlaintextJson = looks_like_legacy_plaintext_json;
	}
}

public static class VaultStorage {
	private const int NONCE_SIZE_BYTES = VaultCrypto.NONCE_SIZE_BYTES;
	private const int TAG_SIZE_BYTES = VaultCrypto.TAG_SIZE_BYTES;
	private const int SALT_SIZE_BYTES = VaultCrypto.SALT_SIZE_BYTES;
	private const int MASTER_KEY_SIZE_BYTES = VaultCrypto.KEY_SIZE_BYTES;

	internal static readonly JsonSerializerOptions StorageJsonOptions = new() {
		WriteIndented = true,
		Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
	};

	public static VaultDocument Load(string file_path) {
		if (!File.Exists(file_path)) {
			throw new FileNotFoundException("找不到加密库文件。", file_path);
		}

		string json = File.ReadAllText(file_path);
		return ParseAndValidate(json);
	}

	public static VaultDocument ParseAndValidate(string json) {
		JsonDocument raw_doc;
		try {
			raw_doc = JsonDocument.Parse(json);
		}
		catch (JsonException ex) {
			throw new InvalidVaultFormatException("文件内容不是合法的 JSON 格式。", false, ex);
		}

		using (raw_doc) {
			JsonElement root = raw_doc.RootElement;
			if (root.ValueKind != JsonValueKind.Object) {
				throw new InvalidVaultFormatException("加密库文件顶层必须是 JSON 对象。");
			}

			int version_value = 0;
			bool has_version = root.TryGetProperty("version", out JsonElement version_prop) && (version_prop.ValueKind == JsonValueKind.Number) && version_prop.TryGetInt32(out version_value);
			bool has_kdf = root.TryGetProperty("kdf", out JsonElement kdf_prop) && (kdf_prop.ValueKind == JsonValueKind.Object);
			bool has_groups = root.TryGetProperty("groups", out JsonElement groups_prop) && (groups_prop.ValueKind == JsonValueKind.Array);

			bool has_enc_master = root.TryGetProperty("encryptedMasterKey", out JsonElement master_prop) && (master_prop.ValueKind == JsonValueKind.Object);
			bool has_public_key = root.TryGetProperty("publicKey", out JsonElement pub_prop) && (pub_prop.ValueKind == JsonValueKind.String);
			bool has_enc_priv = root.TryGetProperty("encryptedPrivateKey", out JsonElement priv_prop) && (priv_prop.ValueKind == JsonValueKind.Object);

			if (!has_version || !has_kdf || !has_groups) {
				bool looks_legacy = !has_version && !has_kdf && !has_enc_master && !has_public_key && !has_enc_priv && root.EnumerateObject().Any();
				string msg = looks_legacy
					? "该文件不是 SecretVault 加密库格式（疑似旧版明文 JSON）。如需导入旧数据，请先进入系统后使用「设置 → 导入旧明文 JSON」。"
					: "加密库文件缺少必要结构字段（version / kdf / groups）。";
				throw new InvalidVaultFormatException(msg, looks_legacy);
			}

			if (version_value == VaultDocument.CURRENT_VERSION) {
				if (!has_enc_master) {
					throw new InvalidVaultFormatException("v2 加密库文件缺少必要字段 encryptedMasterKey。");
				}

				if (root.TryGetProperty("publicKey", out _) || root.TryGetProperty("encryptedPrivateKey", out _)) {
					throw new InvalidVaultFormatException("v2 加密库文件不允许包含已废弃的 v1 字段（publicKey / encryptedPrivateKey）。");
				}
			}
			else if (version_value == VaultDocument.VERSION_1) {
				if (!has_public_key || !has_enc_priv) {
					throw new InvalidVaultFormatException("v1 加密库文件缺少必要字段（publicKey / encryptedPrivateKey）。");
				}
			}
		}

		VaultDocument doc;
		try {
			doc = JsonSerializer.Deserialize<VaultDocument>(json, StorageJsonOptions)
				?? throw new InvalidVaultFormatException("加密库文件反序列化为空。");
		}
		catch (JsonException ex) {
			throw new InvalidVaultFormatException("加密库文件结构损坏，无法解析。", false, ex);
		}

		ValidateDocument(doc);
		return doc;
	}

	public static void ValidateDocument(VaultDocument doc) {
		if ((doc.Version != VaultDocument.CURRENT_VERSION) && (doc.Version != VaultDocument.VERSION_1)) {
			throw new NotSupportedException($"不支持的 Vault 版本: {doc.Version}");
		}

		if ((doc.Kdf is null)
			|| !string.Equals(doc.Kdf.Algorithm, "Argon2id", StringComparison.OrdinalIgnoreCase)
			|| (doc.Kdf.MemoryKb <= 0)
			|| (doc.Kdf.Iterations <= 0)
			|| (doc.Kdf.Parallelism <= 0)) {
			throw new InvalidVaultFormatException("加密库 KDF 参数缺失或无效。");
		}

		byte[] salt = DecodeBase64Required(doc.Kdf.Salt, "kdf.salt");
		if (salt.Length < 8) {
			throw new InvalidVaultFormatException("加密库 Salt 长度无效。");
		}

		if (doc.Version == VaultDocument.CURRENT_VERSION) {
			if (doc.EncryptedMasterKey is null) {
				throw new InvalidVaultFormatException("v2 加密库缺少 encryptedMasterKey 封装。");
			}

			if ((doc.PublicKey is not null) || (doc.EncryptedPrivateKey is not null)) {
				throw new InvalidVaultFormatException("v2 加密库不允许包含已废弃的 v1 非对称密钥字段。");
			}

			byte[] master_cipher = ValidateBlob(
				doc.EncryptedMasterKey.Nonce,
				doc.EncryptedMasterKey.Ciphertext,
				doc.EncryptedMasterKey.Tag,
				"encryptedMasterKey");

			if (master_cipher.Length != MASTER_KEY_SIZE_BYTES) {
				throw new InvalidVaultFormatException($"v2 加密库 encryptedMasterKey.ciphertext 长度必须为 {MASTER_KEY_SIZE_BYTES} 字节。");
			}
		}
		else {
			byte[] pub_spki = DecodeBase64Required(doc.PublicKey, "publicKey");
			try {
				using var ecdh = ECDiffieHellman.Create();
				ecdh.ImportSubjectPublicKeyInfo(pub_spki, out _);
			}
			catch (CryptographicException ex) {
				throw new InvalidVaultFormatException("加密库公钥无效或已损坏。", false, ex);
			}

			if (doc.EncryptedPrivateKey is null) {
				throw new InvalidVaultFormatException("v1 加密库缺少加密私钥封装。");
			}

			ValidateBlob(doc.EncryptedPrivateKey.Nonce, doc.EncryptedPrivateKey.Ciphertext, doc.EncryptedPrivateKey.Tag, "encryptedPrivateKey");
		}

		if (doc.Groups is null) {
			throw new InvalidVaultFormatException("加密库缺少 groups 字段。");
		}

		var group_ids = new HashSet<string>(StringComparer.Ordinal);
		foreach (VaultGroup group in doc.Groups) {
			if ((group is null) || string.IsNullOrWhiteSpace(group.Id) || string.IsNullOrWhiteSpace(group.Title)) {
				throw new InvalidVaultFormatException("加密库存在无效的分组（缺少 id 或 title）。");
			}

			if (!group_ids.Add(group.Id)) {
				throw new InvalidVaultFormatException($"加密库存在重复的分组 ID: {group.Id}");
			}

			if (group.Items is null) {
				throw new InvalidVaultFormatException($"分组「{group.Title}」缺少 items 列表。");
			}

			var item_ids = new HashSet<string>(StringComparer.Ordinal);
			foreach (EncryptedSecretItem item in group.Items) {
				if ((item is null) || string.IsNullOrWhiteSpace(item.Id) || (item.Crypto is null)) {
					throw new InvalidVaultFormatException($"分组「{group.Title}」存在无效的加密记录。");
				}

				if (!item_ids.Add(item.Id)) {
					throw new InvalidVaultFormatException($"分组「{group.Title}」存在重复的记录 ID: {item.Id}");
				}

				if (doc.Version == VaultDocument.CURRENT_VERSION) {
					if (item.Crypto.EphemeralPublicKey is not null) {
						throw new InvalidVaultFormatException($"v2 分组「{group.Title}」的记录不允许包含 ephemeralPublicKey 字段。");
					}

					byte[] item_salt = DecodeBase64Required(item.Crypto.Salt, "item.crypto.salt");
					if (item_salt.Length != SALT_SIZE_BYTES) {
						throw new InvalidVaultFormatException($"v2 字段 item.crypto.salt 长度必须为 {SALT_SIZE_BYTES} 字节。");
					}
				}
				else {
					DecodeBase64Required(item.Crypto.EphemeralPublicKey, "item.crypto.ephemeralPublicKey");
				}

				ValidateBlob(item.Crypto.Nonce, item.Crypto.Ciphertext, item.Crypto.Tag, "item.crypto");
			}
		}
	}

	public static VaultDocument Clone(VaultDocument document) {
		byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(document, StorageJsonOptions);
		return JsonSerializer.Deserialize<VaultDocument>(bytes, StorageJsonOptions)
			?? throw new InvalidOperationException("无法复制内存 Vault 文档。");
	}

	/// <summary>
	/// 在同目录为旧版本加密库落盘一份带时间戳的不可变备份文件（例如 vault.v1.bak.20261212-173500.json）。
	/// </summary>
	public static string CreateVersionedMigrationBackup(string file_path, int source_version) {
		string full_path = Path.GetFullPath(file_path);
		if (!File.Exists(full_path)) {
			throw new FileNotFoundException("找不到待备份的加密库文件。", full_path);
		}

		string dir = Path.GetDirectoryName(full_path) ?? AppContext.BaseDirectory;
		string file_name_no_ext = Path.GetFileNameWithoutExtension(full_path);
		string ext = Path.GetExtension(full_path);
		if (string.IsNullOrEmpty(ext)) {
			ext = ".json";
		}

		string timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
		string backup_path = Path.Combine(dir, $"{file_name_no_ext}.v{source_version}.bak.{timestamp}{ext}");
		int suffix = 1;
		while (File.Exists(backup_path)) {
			backup_path = Path.Combine(dir, $"{file_name_no_ext}.v{source_version}.bak.{timestamp}-{suffix}{ext}");
			suffix++;
		}

		File.Copy(full_path, backup_path, overwrite: false);
		return backup_path;
	}

	/// <summary>
	/// 原子写入加密库文件。
	/// 当 fail_if_exists 为 true 时，严格禁止覆盖已有文件且绝不触碰已有 .bak 备份（防止加载失败后新建库覆盖原库与唯一备份）。
	/// </summary>
	public static void SaveAtomic(string file_path, VaultDocument document, bool fail_if_exists = false) {
		SaveAtomicWithVerification(file_path, document, verify_temp_file: null, fail_if_exists: fail_if_exists);
	}

	/// <summary>
	/// 原子写入加密库文件，支持在替换正式文件前对 .tmp 文件执行自检回调。
	/// </summary>
	public static void SaveAtomicWithVerification(
		string file_path,
		VaultDocument document,
		Action<string>? verify_temp_file,
		bool fail_if_exists = false) {
		string full_path = Path.GetFullPath(file_path);
		string? dir = Path.GetDirectoryName(full_path);
		if (!string.IsNullOrEmpty(dir)) {
			Directory.CreateDirectory(dir);
		}

		if (fail_if_exists && File.Exists(full_path)) {
			throw new IOException($"目标路径已存在文件，拒绝覆盖：{full_path}");
		}

		string tmp_path = $"{full_path}.{Guid.NewGuid():N}.tmp";
		string bak_path = $"{full_path}.bak";
		byte[] utf8_bytes = JsonSerializer.SerializeToUtf8Bytes(document, StorageJsonOptions);

		try {
			using (var fs = new FileStream(tmp_path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
				fs.Write(utf8_bytes, 0, utf8_bytes.Length);
				fs.Flush(flushToDisk: true);
			}

			verify_temp_file?.Invoke(tmp_path);

			if (fail_if_exists) {
				File.Move(tmp_path, full_path, overwrite: false);
			}
			else {
				if (File.Exists(full_path)) {
					File.Copy(full_path, bak_path, overwrite: true);
				}

				File.Move(tmp_path, full_path, overwrite: true);
			}
		}
		finally {
			if (File.Exists(tmp_path)) {
				try {
					File.Delete(tmp_path);
				}
				catch {
				}
			}
		}
	}

	private static byte[] DecodeBase64Required(string? value, string field_name) {
		if (string.IsNullOrWhiteSpace(value)) {
			throw new InvalidVaultFormatException($"加密库字段 {field_name} 为空。");
		}

		try {
			byte[] data = Convert.FromBase64String(value);
			if (data.Length == 0) {
				throw new InvalidVaultFormatException($"加密库字段 {field_name} 内容为空。");
			}
			return data;
		}
		catch (FormatException ex) {
			throw new InvalidVaultFormatException($"加密库字段 {field_name} 不是有效的 Base64 数据。", false, ex);
		}
	}

	private static byte[] ValidateBlob(string? nonce_b64, string? cipher_b64, string? tag_b64, string scope) {
		byte[] nonce = DecodeBase64Required(nonce_b64, $"{scope}.nonce");
		if (nonce.Length != NONCE_SIZE_BYTES) {
			throw new InvalidVaultFormatException($"加密库字段 {scope}.nonce 长度必须为 {NONCE_SIZE_BYTES} 字节。");
		}

		byte[] ciphertext = DecodeBase64Required(cipher_b64, $"{scope}.ciphertext");

		byte[] tag = DecodeBase64Required(tag_b64, $"{scope}.tag");
		if (tag.Length != TAG_SIZE_BYTES) {
			throw new InvalidVaultFormatException($"加密库字段 {scope}.tag 长度必须为 {TAG_SIZE_BYTES} 字节。");
		}

		return ciphertext;
	}
}
