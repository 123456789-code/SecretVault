using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Konscious.Security.Cryptography;
using SecretVault.Core.Models;

namespace SecretVault.Core.Crypto;

public sealed class InvalidMasterPasswordException : Exception
{
    public InvalidMasterPasswordException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }
}

public static class VaultCrypto
{
    private const int KeySizeBytes = 32;
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;
    private const int SaltSizeBytes = 16;

    private static readonly JsonSerializerOptions PayloadJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public static KdfParameters CreateDefaultKdfParameters(
        int memoryKb = 65536,
        int iterations = 3,
        int parallelism = 1)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        return new KdfParameters
        {
            Algorithm = "Argon2id",
            Salt = Convert.ToBase64String(salt),
            MemoryKb = memoryKb,
            Iterations = iterations,
            Parallelism = parallelism
        };
    }

    public static (byte[] PublicKeySpki, byte[] PrivateKeyPkcs8) GenerateKeyPair()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return (ecdh.ExportSubjectPublicKeyInfo(), ecdh.ExportPkcs8PrivateKey());
    }

    public static byte[] DeriveMasterKek(ReadOnlySpan<char> passphrase, KdfParameters kdf)
    {
        if (!string.Equals(kdf.Algorithm, "Argon2id", StringComparison.OrdinalIgnoreCase))
        {
            throw new NotSupportedException($"Unsupported KDF algorithm: {kdf.Algorithm}");
        }

        byte[] passwordBytes = new byte[Encoding.UTF8.GetByteCount(passphrase)];
        byte[] saltBytes = Convert.FromBase64String(kdf.Salt);
        try
        {
            Encoding.UTF8.GetBytes(passphrase, passwordBytes);

            using var argon2 = new Argon2id(passwordBytes)
            {
                Salt = saltBytes,
                DegreeOfParallelism = kdf.Parallelism,
                Iterations = kdf.Iterations,
                MemorySize = kdf.MemoryKb
            };

            return argon2.GetBytes(KeySizeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static EncryptedBlob EncryptPrivateKey(
        ReadOnlySpan<byte> pkcs8PrivateKey,
        ReadOnlySpan<byte> kek,
        int vaultVersion)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] ciphertext = new byte[pkcs8PrivateKey.Length];
        byte[] tag = new byte[TagSizeBytes];
        byte[] aad = Encoding.UTF8.GetBytes($"SecretVault:PrivateKey:v{vaultVersion}");

        using var aes = new AesGcm(kek, TagSizeBytes);
        aes.Encrypt(nonce, pkcs8PrivateKey, ciphertext, tag, aad);

        return new EncryptedBlob
        {
            Nonce = Convert.ToBase64String(nonce),
            Ciphertext = Convert.ToBase64String(ciphertext),
            Tag = Convert.ToBase64String(tag)
        };
    }

    public static byte[] DecryptPrivateKey(
        EncryptedBlob blob,
        ReadOnlySpan<byte> kek,
        int vaultVersion)
    {
        byte[] nonce = Convert.FromBase64String(blob.Nonce);
        byte[] ciphertext = Convert.FromBase64String(blob.Ciphertext);
        byte[] tag = Convert.FromBase64String(blob.Tag);
        byte[] plaintext = new byte[ciphertext.Length];
        byte[] aad = Encoding.UTF8.GetBytes($"SecretVault:PrivateKey:v{vaultVersion}");

        try
        {
            using var aes = new AesGcm(kek, TagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }
        catch (AuthenticationTagMismatchException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new InvalidMasterPasswordException("主口令错误或私钥封装已损坏。", ex);
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new InvalidMasterPasswordException("主口令校验失败。", ex);
        }
    }

    public static ItemCryptoEnvelope EncryptItemPayload(
        SecretPayload payload,
        ReadOnlySpan<byte> vaultPublicKeySpki,
        string groupId,
        string itemId,
        int vaultVersion)
    {
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(payload, PayloadJsonOptions);
        byte[]? sharedSecret = null;
        byte[]? dek = null;

        try
        {
            using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            using var recipient = ECDiffieHellman.Create();
            recipient.ImportSubjectPublicKeyInfo(vaultPublicKeySpki, out _);

            byte[] ephemeralSpki = ephemeral.ExportSubjectPublicKeyInfo();
            byte[] aad = BuildItemAad(vaultVersion, groupId, itemId);

            sharedSecret = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);
            dek = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                ikm: sharedSecret,
                outputLength: KeySizeBytes,
                salt: ephemeralSpki,
                info: aad);

            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[TagSizeBytes];

            using var aes = new AesGcm(dek, TagSizeBytes);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

            return new ItemCryptoEnvelope
            {
                EphemeralPublicKey = Convert.ToBase64String(ephemeralSpki),
                Nonce = Convert.ToBase64String(nonce),
                Ciphertext = Convert.ToBase64String(ciphertext),
                Tag = Convert.ToBase64String(tag)
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (sharedSecret is not null) CryptographicOperations.ZeroMemory(sharedSecret);
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
        }
    }

    public static SecretPayload DecryptItemPayload(
        ItemCryptoEnvelope envelope,
        ECDiffieHellman vaultPrivateKey,
        string groupId,
        string itemId,
        int vaultVersion)
    {
        byte[] ephemeralSpki = Convert.FromBase64String(envelope.EphemeralPublicKey);
        byte[] nonce = Convert.FromBase64String(envelope.Nonce);
        byte[] ciphertext = Convert.FromBase64String(envelope.Ciphertext);
        byte[] tag = Convert.FromBase64String(envelope.Tag);
        byte[] plaintext = new byte[ciphertext.Length];
        byte[]? sharedSecret = null;
        byte[]? dek = null;

        try
        {
            using var ephemeralPublic = ECDiffieHellman.Create();
            ephemeralPublic.ImportSubjectPublicKeyInfo(ephemeralSpki, out _);

            byte[] aad = BuildItemAad(vaultVersion, groupId, itemId);
            sharedSecret = vaultPrivateKey.DeriveRawSecretAgreement(ephemeralPublic.PublicKey);
            dek = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                ikm: sharedSecret,
                outputLength: KeySizeBytes,
                salt: ephemeralSpki,
                info: aad);

            using var aes = new AesGcm(dek, TagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

            var payload = JsonSerializer.Deserialize<SecretPayload>(plaintext, PayloadJsonOptions)
                          ?? throw new CryptographicException("词条载荷为空或格式损坏。");
            return payload;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (sharedSecret is not null) CryptographicOperations.ZeroMemory(sharedSecret);
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
        }
    }

    private static byte[] BuildItemAad(int version, string groupId, string itemId)
        => Encoding.UTF8.GetBytes($"SecretVault:Item:v{version}:{groupId}:{itemId}");
}
