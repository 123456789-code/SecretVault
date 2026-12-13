#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <stdexcept>
#include <string>
#include <vector>

#include "crypto_primitives.h"
#include "vault_recovery.h"

namespace secret_vault {

namespace {

std::string to_lower_ascii(std::string text) {
	for (char& c : text) {
		c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
	}
	return text;
}

std::string format_utc_now_iso8601() {
	std::time_t now = std::time(nullptr);
	std::tm utc_tm = {};
	gmtime_s(&utc_tm, &now);

	char buf[32];
	std::snprintf(
		buf,
		sizeof(buf),
		"%04d-%02d-%02dT%02d:%02d:%02d+00:00",
		utc_tm.tm_year + 1900,
		utc_tm.tm_mon + 1,
		utc_tm.tm_mday,
		utc_tm.tm_hour,
		utc_tm.tm_min,
		utc_tm.tm_sec);
	return std::string(buf);
}

} // namespace

JsonValue decrypt_vault_v2_json(
	const std::string& vault_json_text,
	const std::string& passphrase_utf8,
	RecoverySummary& summary_out) {
	JsonValue root = JsonParser::parse(vault_json_text);
	if (!root.is_object()) {
		throw std::runtime_error("加密库顶层必须是 JSON 对象。");
	}

	int64_t version = root.require_int("version");
	if (version != 2) {
		throw std::runtime_error("仅支持 SecretVault v2 加密库格式（当前文件版本：" + std::to_string(version) + "）。");
	}

	const JsonValue& kdf = root.require("kdf");
	std::string alg = to_lower_ascii(kdf.require_string("algorithm"));
	if (alg != "argon2id") {
		throw std::runtime_error("不支持的 KDF 算法：" + kdf.require_string("algorithm"));
	}

	std::vector<uint8_t> kdf_salt = base64_decode(kdf.require_string("salt"));
	int64_t memory_kb = kdf.require_int("memoryKb");
	int64_t iterations = kdf.require_int("iterations");
	int64_t parallelism = kdf.require_int("parallelism");
	if ((memory_kb <= 0) || (iterations <= 0) || (parallelism <= 0) || (kdf_salt.size() < 8)) {
		throw std::runtime_error("加密库 KDF 参数无效。");
	}

	const JsonValue& enc_master = root.require("encryptedMasterKey");
	std::vector<uint8_t> mk_nonce = base64_decode(enc_master.require_string("nonce"));
	std::vector<uint8_t> mk_cipher = base64_decode(enc_master.require_string("ciphertext"));
	std::vector<uint8_t> mk_tag = base64_decode(enc_master.require_string("tag"));
	if ((mk_nonce.size() != 12) || (mk_cipher.size() != 32) || (mk_tag.size() != 16)) {
		throw std::runtime_error("v2 encryptedMasterKey 长度无效。");
	}

	std::vector<uint8_t> kek;
	std::vector<uint8_t> vmk;

	try {
		kek = argon2id_hash_raw(
			reinterpret_cast<const uint8_t*>(passphrase_utf8.data()),
			passphrase_utf8.size(),
			kdf_salt.data(),
			kdf_salt.size(),
			static_cast<uint32_t>(iterations),
			static_cast<uint32_t>(memory_kb),
			static_cast<uint32_t>(parallelism),
			32U);

		const std::string mk_aad = "SecretVault:VaultMasterKey:v2";
		bool ok = aes_256_gcm_decrypt(
			kek.data(),
			kek.size(),
			mk_nonce.data(),
			mk_nonce.size(),
			mk_cipher.data(),
			mk_cipher.size(),
			mk_tag.data(),
			mk_tag.size(),
			reinterpret_cast<const uint8_t*>(mk_aad.data()),
			mk_aad.size(),
			vmk);

		secure_zero_vector(kek);

		if (!ok || (vmk.size() != 32)) {
			secure_zero_vector(vmk);
			throw InvalidMasterPasswordError("主口令错误或主密钥封装已损坏。");
		}

		const JsonValue& groups = root.require("groups");
		if (!groups.is_array()) {
			throw std::runtime_error("加密库 groups 字段不是数组。");
		}

		JsonValue exported_groups = JsonValue::make_array();
		size_t total_items = 0;

		for (const JsonValue& group : groups.array_val) {
			std::string group_id = group.require_string("id");
			std::string group_title = group.require_string("title");
			const JsonValue* group_updated = group.find("updatedAt");
			const JsonValue& items = group.require("items");
			if (!items.is_array()) {
				throw std::runtime_error("分组「" + group_title + "」的 items 字段不是数组。");
			}

			JsonValue exported_items = JsonValue::make_array();
			for (const JsonValue& item : items.array_val) {
				std::string item_id = item.require_string("id");
				const JsonValue* item_updated = item.find("updatedAt");
				const JsonValue& crypto = item.require("crypto");

				std::vector<uint8_t> item_salt = base64_decode(crypto.require_string("salt"));
				std::vector<uint8_t> nonce = base64_decode(crypto.require_string("nonce"));
				std::vector<uint8_t> cipher = base64_decode(crypto.require_string("ciphertext"));
				std::vector<uint8_t> tag = base64_decode(crypto.require_string("tag"));
				if ((item_salt.size() != 16) || (nonce.size() != 12) || (tag.size() != 16)) {
					throw std::runtime_error("词条 " + item_id + " 加密参数长度无效。");
				}

				std::string aad = "SecretVault:Item:v2:" + group_id + ":" + item_id;
				std::vector<uint8_t> dek = hkdf_sha256(
					vmk.data(),
					vmk.size(),
					item_salt.data(),
					item_salt.size(),
					reinterpret_cast<const uint8_t*>(aad.data()),
					aad.size(),
					32U);

				std::vector<uint8_t> plain_bytes;
				bool item_ok = aes_256_gcm_decrypt(
					dek.data(),
					dek.size(),
					nonce.data(),
					nonce.size(),
					cipher.data(),
					cipher.size(),
					tag.data(),
					tag.size(),
					reinterpret_cast<const uint8_t*>(aad.data()),
					aad.size(),
					plain_bytes);
				secure_zero_vector(dek);

				if (!item_ok) {
					secure_zero_vector(plain_bytes);
					throw std::runtime_error("词条 " + item_id + " 认证标签校验失败（可能已损坏或被篡改）。");
				}

				std::string plain_json(reinterpret_cast<const char*>(plain_bytes.data()), plain_bytes.size());
				secure_zero_vector(plain_bytes);

				JsonValue payload = JsonParser::parse(plain_json);
				secure_zero_string(plain_json);

				JsonValue entry = JsonValue::make_object();
				entry.set("id", JsonValue::make_string(item_id));
				if ((item_updated != nullptr) && item_updated->is_string()) {
					entry.set("updatedAt", *item_updated);
				}
				if (const JsonValue* lbl = payload.find("label")) {
					entry.set("label", *lbl);
				}
				if (const JsonValue* kind = payload.find("kind")) {
					entry.set("kind", *kind);
				}
				for (const char* field_name : { "value", "values", "fields", "note" }) {
					const JsonValue* f = payload.find(field_name);
					if ((f != nullptr) && !f->is_null()) {
						entry.set(field_name, *f);
					}
				}

				exported_items.push(std::move(entry));
				total_items++;
			}

			JsonValue group_out = JsonValue::make_object();
			group_out.set("id", JsonValue::make_string(group_id));
			group_out.set("title", JsonValue::make_string(group_title));
			if ((group_updated != nullptr) && group_updated->is_string()) {
				group_out.set("updatedAt", *group_updated);
			}
			group_out.set("items", std::move(exported_items));
			exported_groups.push(std::move(group_out));
		}

		secure_zero_vector(vmk);

		JsonValue result = JsonValue::make_object();
		result.set("exportedAt", JsonValue::make_string(format_utc_now_iso8601()));
		result.set("sourceVersion", JsonValue::make_int(2));
		result.set("groups", std::move(exported_groups));

		summary_out.source_version = 2;
		summary_out.group_count = groups.array_val.size();
		summary_out.item_count = total_items;
		return result;
	}
	catch (...) {
		secure_zero_vector(kek);
		secure_zero_vector(vmk);
		throw;
	}
}

} // namespace secret_vault
