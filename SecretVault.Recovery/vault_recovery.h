#pragma once

#include <string>

#include "json_mini.h"

namespace secret_vault {

struct RecoverySummary {
	int32_t source_version = 2;
	size_t group_count = 0;
	size_t item_count = 0;
};

// 只读解密 SecretVault v2 加密库 JSON 字符串，输出可读明文 JSON 对象
JsonValue decrypt_vault_v2_json(
	const std::string& vault_json_text,
	const std::string& passphrase_utf8,
	RecoverySummary& summary_out);

} // namespace secret_vault
