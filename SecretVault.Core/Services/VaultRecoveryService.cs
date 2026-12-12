using System.Security.Cryptography;
using System.Text.Json.Serialization;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Storage;

namespace SecretVault.Core.Services;

public sealed class RecoveredVaultExport {
	[JsonPropertyName("exportedAt")]
	public DateTimeOffset ExportedAt { get; init; } = DateTimeOffset.UtcNow;

	[JsonPropertyName("sourceVersion")]
	public int SourceVersion { get; init; }

	[JsonPropertyName("groups")]
	public List<RecoveredGroupExport> Groups { get; init; } = [];
}

public sealed class RecoveredGroupExport {
	[JsonPropertyName("id")]
	public string Id { get; init; } = string.Empty;

	[JsonPropertyName("title")]
	public string Title { get; init; } = string.Empty;

	[JsonPropertyName("updatedAt")]
	public DateTimeOffset UpdatedAt { get; init; }

	[JsonPropertyName("items")]
	public List<RecoveredItemExport> Items { get; init; } = [];
}

public sealed class RecoveredItemExport {
	[JsonPropertyName("id")]
	public string Id { get; init; } = string.Empty;

	[JsonPropertyName("updatedAt")]
	public DateTimeOffset UpdatedAt { get; init; }

	[JsonPropertyName("label")]
	public string Label { get; init; } = string.Empty;

	[JsonPropertyName("kind")]
	public SecretItemKind Kind { get; init; }

	[JsonPropertyName("value")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public string? Value { get; init; }

	[JsonPropertyName("values")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public List<string>? Values { get; init; }

	[JsonPropertyName("fields")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public List<SecretFieldPair>? Fields { get; init; }

	[JsonPropertyName("note")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public string? Note { get; init; }
}

/// <summary>
/// 只读全量还原服务：同时兼容 v2（主力）与 v1（历史兼容），绝不修改原库文件。
/// </summary>
public static class VaultRecoveryService {
	public static RecoveredVaultExport DecryptVaultFile(string vault_file_path, ReadOnlySpan<char> master_passphrase) {
		VaultDocument doc = VaultStorage.Load(vault_file_path);
		return DecryptVaultDocument(doc, master_passphrase);
	}

	public static RecoveredVaultExport DecryptVaultDocument(VaultDocument doc, ReadOnlySpan<char> master_passphrase) {
		VaultStorage.ValidateDocument(doc);

		byte[]? kek = null;
		byte[]? vmk = null;
		byte[]? priv_pkcs8 = null;

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, doc.Kdf);
			var exported_groups = new List<RecoveredGroupExport>(doc.Groups.Count);

			if (doc.Version == VaultDocument.CURRENT_VERSION) {
				vmk = VaultCrypto.DecryptMasterKey(doc.EncryptedMasterKey!, kek, doc.Version);

				foreach (VaultGroup group in doc.Groups) {
					var exported_items = new List<RecoveredItemExport>(group.Items.Count);
					foreach (EncryptedSecretItem item in group.Items) {
						SecretPayload payload = VaultCrypto.DecryptItemPayload(item.Crypto, vmk, group.Id, item.Id, doc.Version);
						exported_items.Add(ToRecoveredItem(item, payload));
					}

					exported_groups.Add(new RecoveredGroupExport {
						Id = group.Id,
						Title = group.Title,
						UpdatedAt = group.UpdatedAt,
						Items = exported_items
					});
				}
			}
			else if (doc.Version == VaultDocument.VERSION_1) {
				priv_pkcs8 = VaultCrypto.DecryptPrivateKeyV1(doc.EncryptedPrivateKey!, kek);
				using var ecdh_private = ECDiffieHellman.Create();
				ecdh_private.ImportPkcs8PrivateKey(priv_pkcs8, out _);

				foreach (VaultGroup group in doc.Groups) {
					var exported_items = new List<RecoveredItemExport>(group.Items.Count);
					foreach (EncryptedSecretItem item in group.Items) {
						SecretPayload payload = VaultCrypto.DecryptItemPayloadV1(item.Crypto, ecdh_private, group.Id, item.Id);
						exported_items.Add(ToRecoveredItem(item, payload));
					}

					exported_groups.Add(new RecoveredGroupExport {
						Id = group.Id,
						Title = group.Title,
						UpdatedAt = group.UpdatedAt,
						Items = exported_items
					});
				}
			}
			else {
				throw new NotSupportedException($"不支持的 Vault 版本: {doc.Version}");
			}

			return new RecoveredVaultExport {
				ExportedAt = DateTimeOffset.UtcNow,
				SourceVersion = doc.Version,
				Groups = exported_groups
			};
		}
		finally {
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
			if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
			if (priv_pkcs8 is not null) CryptographicOperations.ZeroMemory(priv_pkcs8);
		}
	}

	private static RecoveredItemExport ToRecoveredItem(EncryptedSecretItem item, SecretPayload payload) {
		return new RecoveredItemExport {
			Id = item.Id,
			UpdatedAt = item.UpdatedAt,
			Label = payload.Label,
			Kind = payload.Kind,
			Value = payload.Value,
			Values = payload.Values,
			Fields = payload.Fields,
			Note = payload.Note
		};
	}
}
