using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Konscious.Security.Cryptography;
using SecretVault.Core.Models;

namespace SecretVault.Core.Crypto;

public sealed class InvalidMasterPasswordException : Exception {
	public InvalidMasterPasswordException(string message, Exception? inner = null)
		: base(message, inner) {
	}
}

public static class VaultCrypto {
	public const int KEY_SIZE_BYTES = 32;
	public const int NONCE_SIZE_BYTES = 12;
	public const int TAG_SIZE_BYTES = 16;
	public const int SALT_SIZE_BYTES = 16;

	internal static readonly JsonSerializerOptions PayloadJsonOptions = new() {
		PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
		WriteIndented = false
	};

	public static KdfParameters CreateDefaultKdfParameters(
		int memory_kb = 65536,
		int iterations = 3,
		int parallelism = 1) {
		byte[] salt = RandomNumberGenerator.GetBytes(SALT_SIZE_BYTES);
		return new KdfParameters {
			Algorithm = "Argon2id",
			Salt = Convert.ToBase64String(salt),
			MemoryKb = memory_kb,
			Iterations = iterations,
			Parallelism = parallelism
		};
	}

	public static byte[] GenerateMasterKey() {
		return RandomNumberGenerator.GetBytes(KEY_SIZE_BYTES);
	}

	public static byte[] DeriveMasterKek(ReadOnlySpan<char> passphrase, KdfParameters kdf) {
		if (!string.Equals(kdf.Algorithm, "Argon2id", StringComparison.OrdinalIgnoreCase)) {
			throw new NotSupportedException($"Unsupported KDF algorithm: {kdf.Algorithm}");
		}

		byte[] password_bytes = new byte[Encoding.UTF8.GetByteCount(passphrase)];
		byte[] salt_bytes = Convert.FromBase64String(kdf.Salt);
		try {
			Encoding.UTF8.GetBytes(passphrase, password_bytes);

			using var argon2 = new Argon2id(password_bytes) {
				Salt = salt_bytes,
				DegreeOfParallelism = kdf.Parallelism,
				Iterations = kdf.Iterations,
				MemorySize = kdf.MemoryKb
			};

			return argon2.GetBytes(KEY_SIZE_BYTES);
		}
		finally {
			CryptographicOperations.ZeroMemory(password_bytes);
		}
	}

	public static EncryptedBlob EncryptMasterKey(
		ReadOnlySpan<byte> master_key,
		ReadOnlySpan<byte> kek,
		int vault_version = VaultDocument.CURRENT_VERSION) {
		if (master_key.Length != KEY_SIZE_BYTES) {
			throw new ArgumentException($"库级主密钥长度必须为 {KEY_SIZE_BYTES} 字节。", nameof(master_key));
		}

		byte[] nonce = RandomNumberGenerator.GetBytes(NONCE_SIZE_BYTES);
		byte[] ciphertext = new byte[master_key.Length];
		byte[] tag = new byte[TAG_SIZE_BYTES];
		byte[] aad = BuildMasterKeyAad(vault_version);

		using var aes = new AesGcm(kek, TAG_SIZE_BYTES);
		aes.Encrypt(nonce, master_key, ciphertext, tag, aad);

		return new EncryptedBlob {
			Nonce = Convert.ToBase64String(nonce),
			Ciphertext = Convert.ToBase64String(ciphertext),
			Tag = Convert.ToBase64String(tag)
		};
	}

	public static byte[] DecryptMasterKey(
		EncryptedBlob blob,
		ReadOnlySpan<byte> kek,
		int vault_version = VaultDocument.CURRENT_VERSION) {
		byte[] nonce = Convert.FromBase64String(blob.Nonce);
		byte[] ciphertext = Convert.FromBase64String(blob.Ciphertext);
		byte[] tag = Convert.FromBase64String(blob.Tag);
		byte[] plaintext = new byte[ciphertext.Length];
		byte[] aad = BuildMasterKeyAad(vault_version);

		try {
			using var aes = new AesGcm(kek, TAG_SIZE_BYTES);
			aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
			if (plaintext.Length != KEY_SIZE_BYTES) {
				CryptographicOperations.ZeroMemory(plaintext);
				throw new InvalidMasterPasswordException("库级主密钥长度异常或封装已损坏。");
			}
			return plaintext;
		}
		catch (AuthenticationTagMismatchException ex) {
			CryptographicOperations.ZeroMemory(plaintext);
			throw new InvalidMasterPasswordException("主口令错误或主密钥封装已损坏。", ex);
		}
		catch (CryptographicException ex) {
			CryptographicOperations.ZeroMemory(plaintext);
			throw new InvalidMasterPasswordException("主口令校验失败。", ex);
		}
	}

	public static ItemCryptoEnvelope EncryptItemPayload(
		SecretPayload payload,
		ReadOnlySpan<byte> master_key,
		string group_id,
		string item_id,
		int vault_version = VaultDocument.CURRENT_VERSION) {
		if (master_key.Length != KEY_SIZE_BYTES) {
			throw new ArgumentException($"库级主密钥长度必须为 {KEY_SIZE_BYTES} 字节。", nameof(master_key));
		}

		byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(payload, PayloadJsonOptions);
		byte[]? dek = null;

		try {
			byte[] item_salt = RandomNumberGenerator.GetBytes(SALT_SIZE_BYTES);
			byte[] nonce = RandomNumberGenerator.GetBytes(NONCE_SIZE_BYTES);
			byte[] aad = BuildItemAad(vault_version, group_id, item_id);

			dek = new byte[KEY_SIZE_BYTES];
			HKDF.DeriveKey(
				HashAlgorithmName.SHA256,
				ikm: master_key,
				output: dek,
				salt: item_salt,
				info: aad);

			byte[] ciphertext = new byte[plaintext.Length];
			byte[] tag = new byte[TAG_SIZE_BYTES];

			using var aes = new AesGcm(dek, TAG_SIZE_BYTES);
			aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

			return new ItemCryptoEnvelope {
				Salt = Convert.ToBase64String(item_salt),
				Nonce = Convert.ToBase64String(nonce),
				Ciphertext = Convert.ToBase64String(ciphertext),
				Tag = Convert.ToBase64String(tag)
			};
		}
		finally {
			CryptographicOperations.ZeroMemory(plaintext);
			if (dek is not null) CryptographicOperations.ZeroMemory(dek);
		}
	}

	public static SecretPayload DecryptItemPayload(
		ItemCryptoEnvelope envelope,
		ReadOnlySpan<byte> master_key,
		string group_id,
		string item_id,
		int vault_version = VaultDocument.CURRENT_VERSION) {
		if (master_key.Length != KEY_SIZE_BYTES) {
			throw new ArgumentException($"库级主密钥长度必须为 {KEY_SIZE_BYTES} 字节。", nameof(master_key));
		}

		if (string.IsNullOrWhiteSpace(envelope.Salt)) {
			throw new CryptographicException("词条缺少 salt 字段。");
		}

		byte[] item_salt = Convert.FromBase64String(envelope.Salt);
		if (item_salt.Length != SALT_SIZE_BYTES) {
			throw new CryptographicException($"词条 salt 长度必须为 {SALT_SIZE_BYTES} 字节。");
		}

		byte[] nonce = Convert.FromBase64String(envelope.Nonce);
		byte[] ciphertext = Convert.FromBase64String(envelope.Ciphertext);
		byte[] tag = Convert.FromBase64String(envelope.Tag);
		byte[] plaintext = new byte[ciphertext.Length];
		byte[]? dek = null;

		try {
			byte[] aad = BuildItemAad(vault_version, group_id, item_id);
			dek = new byte[KEY_SIZE_BYTES];
			HKDF.DeriveKey(
				HashAlgorithmName.SHA256,
				ikm: master_key,
				output: dek,
				salt: item_salt,
				info: aad);

			using var aes = new AesGcm(dek, TAG_SIZE_BYTES);
			aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

			SecretPayload payload = JsonSerializer.Deserialize<SecretPayload>(plaintext, PayloadJsonOptions)
				?? throw new CryptographicException("词条载荷为空或格式损坏。");
			return payload;
		}
		finally {
			CryptographicOperations.ZeroMemory(plaintext);
			if (dek is not null) CryptographicOperations.ZeroMemory(dek);
		}
	}

	private static byte[] BuildMasterKeyAad(int version) {
		return Encoding.UTF8.GetBytes($"SecretVault:VaultMasterKey:v{version}");
	}

	private static byte[] BuildItemAad(int version, string group_id, string item_id) {
		return Encoding.UTF8.GetBytes($"SecretVault:Item:v{version}:{group_id}:{item_id}");
	}
}
