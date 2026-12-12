using System.Text.Json.Serialization;

namespace SecretVault.Core.Models;

public sealed class VaultDocument {
	public const int VERSION_1 = 1;
	public const int CURRENT_VERSION = 2;

	/// <summary>
	/// 默认值为 0（而非 CURRENT_VERSION），防止缺失 version 字段的普通 JSON 被误识别为合法空库。
	/// </summary>
	[JsonPropertyName("version")]
	public int Version { get; set; }

	[JsonPropertyName("kdf")]
	public KdfParameters Kdf { get; set; } = new();

	/// <summary>
	/// v2 纯对称后量子协议字段：由 KEK 封装的 32 字节库级主密钥（VMK）。
	/// </summary>
	[JsonPropertyName("encryptedMasterKey")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public EncryptedBlob? EncryptedMasterKey { get; set; }

	/// <summary>
	/// v1 历史兼容字段（仅用于只读解密与迁移，v2 序列化时为 null 不输出）。
	/// </summary>
	[JsonPropertyName("publicKey")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public string? PublicKey { get; set; }

	/// <summary>
	/// v1 历史兼容字段（仅用于只读解密与迁移，v2 序列化时为 null 不输出）。
	/// </summary>
	[JsonPropertyName("encryptedPrivateKey")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public EncryptedBlob? EncryptedPrivateKey { get; set; }

	[JsonPropertyName("groups")]
	public List<VaultGroup> Groups { get; set; } = [];
}

public sealed class KdfParameters {
	[JsonPropertyName("algorithm")]
	public string Algorithm { get; set; } = string.Empty;

	[JsonPropertyName("salt")]
	public string Salt { get; set; } = string.Empty;

	[JsonPropertyName("memoryKb")]
	public int MemoryKb { get; set; }

	[JsonPropertyName("iterations")]
	public int Iterations { get; set; }

	[JsonPropertyName("parallelism")]
	public int Parallelism { get; set; }
}

public sealed class EncryptedBlob {
	[JsonPropertyName("nonce")]
	public string Nonce { get; set; } = string.Empty;

	[JsonPropertyName("ciphertext")]
	public string Ciphertext { get; set; } = string.Empty;

	[JsonPropertyName("tag")]
	public string Tag { get; set; } = string.Empty;
}

public sealed class VaultGroup {
	[JsonPropertyName("id")]
	public string Id { get; set; } = string.Empty;

	[JsonPropertyName("title")]
	public string Title { get; set; } = string.Empty;

	[JsonPropertyName("updatedAt")]
	public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

	[JsonPropertyName("items")]
	public List<EncryptedSecretItem> Items { get; set; } = [];
}

public sealed class EncryptedSecretItem {
	[JsonPropertyName("id")]
	public string Id { get; set; } = string.Empty;

	[JsonPropertyName("updatedAt")]
	public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

	[JsonPropertyName("crypto")]
	public ItemCryptoEnvelope Crypto { get; set; } = new();
}

public sealed class ItemCryptoEnvelope {
	/// <summary>
	/// v2 字段：每条词条独立的 16 字节随机 HKDF Salt（Base64）。
	/// </summary>
	[JsonPropertyName("salt")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public string? Salt { get; set; }

	/// <summary>
	/// v1 历史兼容字段（仅用于只读解密与迁移，v2 序列化时为 null 不输出）。
	/// </summary>
	[JsonPropertyName("ephemeralPublicKey")]
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	public string? EphemeralPublicKey { get; set; }

	[JsonPropertyName("nonce")]
	public string Nonce { get; set; } = string.Empty;

	[JsonPropertyName("ciphertext")]
	public string Ciphertext { get; set; } = string.Empty;

	[JsonPropertyName("tag")]
	public string Tag { get; set; } = string.Empty;
}
