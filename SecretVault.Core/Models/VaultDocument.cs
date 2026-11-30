using System.Text.Json.Serialization;

namespace SecretVault.Core.Models;

public sealed class VaultDocument
{
    public const int CurrentVersion = 1;

    [JsonPropertyName("version")]
    public int Version { get; set; } = CurrentVersion;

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
    public string Algorithm { get; set; } = "Argon2id";

    [JsonPropertyName("salt")]
    public string Salt { get; set; } = string.Empty;

    [JsonPropertyName("memoryKb")]
    public int MemoryKb { get; set; } = 65536;

    [JsonPropertyName("iterations")]
    public int Iterations { get; set; } = 3;

    [JsonPropertyName("parallelism")]
    public int Parallelism { get; set; } = 1;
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
    public string Id { get; set; } = Guid.NewGuid().ToString("D");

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
    public string Id { get; set; } = Guid.NewGuid().ToString("D");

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
