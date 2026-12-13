#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace secret_vault {

class InvalidMasterPasswordError : public std::runtime_error {
public:
	explicit InvalidMasterPasswordError(const std::string& message)
		: std::runtime_error(message) {
	}
};

void secure_zero_memory(void* ptr, size_t len);

template <typename T>
void secure_zero_vector(std::vector<T>& vec) {
	if (!vec.empty()) {
		secure_zero_memory(vec.data(), vec.size() * sizeof(T));
		vec.clear();
	}
}

void secure_zero_string(std::string& str);

std::vector<uint8_t> base64_decode(const std::string& input);

// RFC 9106 Argon2id (version 0x13)
std::vector<uint8_t> argon2id_hash_raw(
	const uint8_t* password,
	size_t password_len,
	const uint8_t* salt,
	size_t salt_len,
	uint32_t iterations,
	uint32_t memory_kb,
	uint32_t parallelism,
	uint32_t out_len);

// RFC 5869 HKDF-SHA256
std::vector<uint8_t> hkdf_sha256(
	const uint8_t* ikm,
	size_t ikm_len,
	const uint8_t* salt,
	size_t salt_len,
	const uint8_t* info,
	size_t info_len,
	size_t out_len);

// Windows CNG AES-256-GCM 解密（返回 false 表示认证标签校验失败）
bool aes_256_gcm_decrypt(
	const uint8_t* key,
	size_t key_len,
	const uint8_t* nonce,
	size_t nonce_len,
	const uint8_t* ciphertext,
	size_t ciphertext_len,
	const uint8_t* tag,
	size_t tag_len,
	const uint8_t* aad,
	size_t aad_len,
	std::vector<uint8_t>& plaintext_out);

} // namespace secret_vault
