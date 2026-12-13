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
/// 只读全量还原服务（纯 v2 格式），绝不修改原库文件。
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

		try {
			kek = VaultCrypto.DeriveMasterKek(master_passphrase, doc.Kdf);
			vmk = VaultCrypto.DecryptMasterKey(doc.EncryptedMasterKey, kek, doc.Version);

			var exported_groups = new List<RecoveredGroupExport>(doc.Groups.Count);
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

			return new RecoveredVaultExport {
				ExportedAt = DateTimeOffset.UtcNow,
				SourceVersion = doc.Version,
				Groups = exported_groups
			};
		}
		finally {
			if (kek is not null) CryptographicOperations.ZeroMemory(kek);
			if (vmk is not null) CryptographicOperations.ZeroMemory(vmk);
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
