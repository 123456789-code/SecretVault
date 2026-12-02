using System.Text.Json.Serialization;

namespace SecretVault.Core.Models;

public sealed class VaultDocument
{
    public const int CurrentVersion = 1;

    /// <summary>
    /// 默认值为 0（而非 CurrentVersion），防止缺失 version 字段的普通 JSON 被误识别为合法空库。
    /// </summary>
    [JsonPropertyName("version")]
    public int Version { get; set; }

    [JsonPropertyName("kdf")]
    public KdfParameters Kdf { get; set; } = new();

    [JsonPropertyName("publicKey")]
    public string PublicKey { get; set; } = string.Empty;

    [JsonPropertyName("encryptedPrivateKey")]
    public EncryptedBlob EncryptedPrivateKey { get; set; } = new();

    [JsonPropertyName("groups")]
    public List<VaultGroup> Groups { get; set; } = [];
}

public sealed class KdfParameters
{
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

public sealed class EncryptedBlob
{
    [JsonPropertyName("nonce")]
    public string Nonce { get; set; } = string.Empty;

    [JsonPropertyName("ciphertext")]
    public string Ciphertext { get; set; } = string.Empty;

    [JsonPropertyName("tag")]
    public string Tag { get; set; } = string.Empty;
}

public sealed class VaultGroup
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("updatedAt")]
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    [JsonPropertyName("items")]
    public List<EncryptedSecretItem> Items { get; set; } = [];
}

public sealed class EncryptedSecretItem
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("updatedAt")]
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    [JsonPropertyName("crypto")]
    public ItemCryptoEnvelope Crypto { get; set; } = new();
}

public sealed class ItemCryptoEnvelope
{
    [JsonPropertyName("ephemeralPublicKey")]
    public string EphemeralPublicKey { get; set; } = string.Empty;

    [JsonPropertyName("nonce")]
    public string Nonce { get; set; } = string.Empty;

    [JsonPropertyName("ciphertext")]
    public string Ciphertext { get; set; } = string.Empty;

    [JsonPropertyName("tag")]
    public string Tag { get; set; } = string.Empty;
}
