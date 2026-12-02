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
	private const int KEY_SIZE_BYTES = 32;
	private const int NONCE_SIZE_BYTES = 12;
	private const int TAG_SIZE_BYTES = 16;
	private const int SALT_SIZE_BYTES = 16;

	private static readonly JsonSerializerOptions PayloadJsonOptions = new() {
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

	public static (byte[] PublicKeySpki, byte[] PrivateKeyPkcs8) GenerateKeyPair() {
		using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
		return (ecdh.ExportSubjectPublicKeyInfo(), ecdh.ExportPkcs8PrivateKey());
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

	public static EncryptedBlob EncryptPrivateKey(
		ReadOnlySpan<byte> pkcs8_private_key,
		ReadOnlySpan<byte> kek,
		int vault_version) {
		byte[] nonce = RandomNumberGenerator.GetBytes(NONCE_SIZE_BYTES);
		byte[] ciphertext = new byte[pkcs8_private_key.Length];
		byte[] tag = new byte[TAG_SIZE_BYTES];
		byte[] aad = Encoding.UTF8.GetBytes($"SecretVault:PrivateKey:v{vault_version}");

		using var aes = new AesGcm(kek, TAG_SIZE_BYTES);
		aes.Encrypt(nonce, pkcs8_private_key, ciphertext, tag, aad);

		return new EncryptedBlob {
			Nonce = Convert.ToBase64String(nonce),
			Ciphertext = Convert.ToBase64String(ciphertext),
			Tag = Convert.ToBase64String(tag)
		};
	}

	public static byte[] DecryptPrivateKey(
		EncryptedBlob blob,
		ReadOnlySpan<byte> kek,
		int vault_version) {
		byte[] nonce = Convert.FromBase64String(blob.Nonce);
		byte[] ciphertext = Convert.FromBase64String(blob.Ciphertext);
		byte[] tag = Convert.FromBase64String(blob.Tag);
		byte[] plaintext = new byte[ciphertext.Length];
		byte[] aad = Encoding.UTF8.GetBytes($"SecretVault:PrivateKey:v{vault_version}");

		try {
			using var aes = new AesGcm(kek, TAG_SIZE_BYTES);
			aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
			return plaintext;
		}
		catch (AuthenticationTagMismatchException ex) {
			CryptographicOperations.ZeroMemory(plaintext);
			throw new InvalidMasterPasswordException("主口令错误或私钥封装已损坏。", ex);
		}
		catch (CryptographicException ex) {
			CryptographicOperations.ZeroMemory(plaintext);
			throw new InvalidMasterPasswordException("主口令校验失败。", ex);
		}
	}

	public static ItemCryptoEnvelope EncryptItemPayload(
		SecretPayload payload,
		ReadOnlySpan<byte> vault_public_key_spki,
		string group_id,
		string item_id,
		int vault_version) {
		byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(payload, PayloadJsonOptions);
		byte[]? shared_secret = null;
		byte[]? dek = null;

		try {
			using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
			using var recipient = ECDiffieHellman.Create();
			recipient.ImportSubjectPublicKeyInfo(vault_public_key_spki, out _);

			byte[] ephemeral_spki = ephemeral.ExportSubjectPublicKeyInfo();
			byte[] aad = BuildItemAad(vault_version, group_id, item_id);

			shared_secret = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);
			dek = HKDF.DeriveKey(
				HashAlgorithmName.SHA256,
				ikm: shared_secret,
				outputLength: KEY_SIZE_BYTES,
				salt: ephemeral_spki,
				info: aad);

			byte[] nonce = RandomNumberGenerator.GetBytes(NONCE_SIZE_BYTES);
			byte[] ciphertext = new byte[plaintext.Length];
			byte[] tag = new byte[TAG_SIZE_BYTES];

			using var aes = new AesGcm(dek, TAG_SIZE_BYTES);
			aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

			return new ItemCryptoEnvelope {
				EphemeralPublicKey = Convert.ToBase64String(ephemeral_spki),
				Nonce = Convert.ToBase64String(nonce),
				Ciphertext = Convert.ToBase64String(ciphertext),
				Tag = Convert.ToBase64String(tag)
			};
		}
		finally {
			CryptographicOperations.ZeroMemory(plaintext);
			if (shared_secret is not null) CryptographicOperations.ZeroMemory(shared_secret);
			if (dek is not null) CryptographicOperations.ZeroMemory(dek);
		}
	}

	public static SecretPayload DecryptItemPayload(
		ItemCryptoEnvelope envelope,
		ECDiffieHellman vault_private_key,
		string group_id,
		string item_id,
		int vault_version) {
		byte[] ephemeral_spki = Convert.FromBase64String(envelope.EphemeralPublicKey);
		byte[] nonce = Convert.FromBase64String(envelope.Nonce);
		byte[] ciphertext = Convert.FromBase64String(envelope.Ciphertext);
		byte[] tag = Convert.FromBase64String(envelope.Tag);
		byte[] plaintext = new byte[ciphertext.Length];
		byte[]? shared_secret = null;
		byte[]? dek = null;

		try {
			using var ephemeral_public = ECDiffieHellman.Create();
			ephemeral_public.ImportSubjectPublicKeyInfo(ephemeral_spki, out _);

			byte[] aad = BuildItemAad(vault_version, group_id, item_id);
			shared_secret = vault_private_key.DeriveRawSecretAgreement(ephemeral_public.PublicKey);
			dek = HKDF.DeriveKey(
				HashAlgorithmName.SHA256,
				ikm: shared_secret,
				outputLength: KEY_SIZE_BYTES,
				salt: ephemeral_spki,
				info: aad);

			using var aes = new AesGcm(dek, TAG_SIZE_BYTES);
			aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

			SecretPayload payload = JsonSerializer.Deserialize<SecretPayload>(plaintext, PayloadJsonOptions)
				?? throw new CryptographicException("词条载荷为空或格式损坏。");
			return payload;
		}
		finally {
			CryptographicOperations.ZeroMemory(plaintext);
			if (shared_secret is not null) CryptographicOperations.ZeroMemory(shared_secret);
			if (dek is not null) CryptographicOperations.ZeroMemory(dek);
		}
	}

	private static byte[] BuildItemAad(int version, string group_id, string item_id) {
		return Encoding.UTF8.GetBytes($"SecretVault:Item:v{version}:{group_id}:{item_id}");
	}
}
