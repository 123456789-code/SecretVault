#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace secret_vault {

enum class JsonType {
	Null,
	Bool,
	Int,
	Double,
	String,
	Array,
	Object
};

class JsonValue {
public:
	using ArrayType = std::vector<JsonValue>;
	using ObjectType = std::vector<std::pair<std::string, JsonValue>>;

	JsonType type = JsonType::Null;
	bool bool_val = false;
	int64_t int_val = 0;
	double double_val = 0.0;
	std::string str_val;
	ArrayType array_val;
	ObjectType object_val;

	static JsonValue make_null() {
		return JsonValue();
	}

	static JsonValue make_bool(bool value) {
		JsonValue v;
		v.type = JsonType::Bool;
		v.bool_val = value;
		return v;
	}

	static JsonValue make_int(int64_t value) {
		JsonValue v;
		v.type = JsonType::Int;
		v.int_val = value;
		return v;
	}

	static JsonValue make_string(std::string value) {
		JsonValue v;
		v.type = JsonType::String;
		v.str_val = std::move(value);
		return v;
	}

	static JsonValue make_array() {
		JsonValue v;
		v.type = JsonType::Array;
		return v;
	}

	static JsonValue make_object() {
		JsonValue v;
		v.type = JsonType::Object;
		return v;
	}

	bool is_null() const { return type == JsonType::Null; }
	bool is_object() const { return type == JsonType::Object; }
	bool is_array() const { return type == JsonType::Array; }
	bool is_string() const { return type == JsonType::String; }
	bool is_int() const { return type == JsonType::Int; }

	const JsonValue* find(const std::string& key) const {
		if (type != JsonType::Object) return nullptr;
		for (const auto& kv : object_val) {
			if (kv.first == key) return &kv.second;
		}
		return nullptr;
	}

	const JsonValue& require(const std::string& key) const {
		const JsonValue* found = find(key);
		if (found == nullptr) {
			throw std::runtime_error("JSON 缺少必要字段: " + key);
		}
		return *found;
	}

	std::string require_string(const std::string& key) const {
		const JsonValue& val = require(key);
		if (!val.is_string()) {
			throw std::runtime_error("JSON 字段不是字符串: " + key);
		}
		return val.str_val;
	}

	int64_t require_int(const std::string& key) const {
		const JsonValue& val = require(key);
		if (!val.is_int()) {
			throw std::runtime_error("JSON 字段不是整数: " + key);
		}
		return val.int_val;
	}

	void set(const std::string& key, JsonValue value) {
		if (type != JsonType::Object) {
			type = JsonType::Object;
			object_val.clear();
		}
		for (auto& kv : object_val) {
			if (kv.first == key) {
				kv.second = std::move(value);
				return;
			}
		}
		object_val.emplace_back(key, std::move(value));
	}

	void push(JsonValue value) {
		if (type != JsonType::Array) {
			type = JsonType::Array;
			array_val.clear();
		}
		array_val.push_back(std::move(value));
	}
};

class JsonParser {
public:
	static JsonValue parse(const std::string& input) {
		JsonParser parser(input);
		parser.skip_bom();
		parser.skip_ws();
		JsonValue result = parser.parse_value();
		parser.skip_ws();
		if (parser.pos != parser.src.size()) {
			throw std::runtime_error("JSON 末尾存在多余字符。");
		}
		return result;
	}

private:
	const std::string& src;
	size_t pos = 0;

	explicit JsonParser(const std::string& input)
		: src(input), pos(0) {
	}

	void skip_bom() {
		if ((src.size() >= 3)
			&& (static_cast<uint8_t>(src[0]) == 0xEF)
			&& (static_cast<uint8_t>(src[1]) == 0xBB)
			&& (static_cast<uint8_t>(src[2]) == 0xBF)) {
			pos = 3;
		}
	}

	void skip_ws() {
		while (pos < src.size()) {
			char c = src[pos];
			if ((c == ' ') || (c == '\t') || (c == '\r') || (c == '\n')) {
				pos++;
			}
			else {
				break;
			}
		}
	}

	char peek() const {
		if (pos >= src.size()) {
			throw std::runtime_error("JSON 意外结束。");
		}
		return src[pos];
	}

	JsonValue parse_value() {
		skip_ws();
		char c = peek();
		switch (c) {
		case '{':
			return parse_object();
		case '[':
			return parse_array();
		case '"':
			return JsonValue::make_string(parse_string());
		case 't':
			expect_literal("true");
			return JsonValue::make_bool(true);
		case 'f':
			expect_literal("false");
			return JsonValue::make_bool(false);
		case 'n':
			expect_literal("null");
			return JsonValue::make_null();
		default:
			if ((c == '-') || ((c >= '0') && (c <= '9'))) {
				return parse_number();
			}
			throw std::runtime_error("JSON 遇到非法字符。");
		}
	}

	void expect_literal(const char* literal) {
		for (size_t i = 0; literal[i] != '\0'; i++) {
			if ((pos >= src.size()) || (src[pos] != literal[i])) {
				throw std::runtime_error("JSON 字面量格式无效。");
			}
			pos++;
		}
	}

	JsonValue parse_object() {
		pos++; // '{'
		JsonValue obj = JsonValue::make_object();
		skip_ws();
		if (peek() == '}') {
			pos++;
			return obj;
		}

		while (true) {
			skip_ws();
			if (peek() != '"') {
				throw std::runtime_error("JSON 对象键必须是字符串。");
			}
			std::string key = parse_string();
			skip_ws();
			if (peek() != ':') {
				throw std::runtime_error("JSON 对象缺少冒号。");
			}
			pos++;
			JsonValue val = parse_value();
			obj.set(key, std::move(val));
			skip_ws();
			char next = peek();
			if (next == '}') {
				pos++;
				break;
			}
			if (next != ',') {
				throw std::runtime_error("JSON 对象缺少逗号或右花括号。");
			}
			pos++;
		}
		return obj;
	}

	JsonValue parse_array() {
		pos++; // '['
		JsonValue arr = JsonValue::make_array();
		skip_ws();
		if (peek() == ']') {
			pos++;
			return arr;
		}

		while (true) {
			arr.push(parse_value());
			skip_ws();
			char next = peek();
			if (next == ']') {
				pos++;
				break;
			}
			if (next != ',') {
				throw std::runtime_error("JSON 数组缺少逗号或右方括号。");
			}
			pos++;
		}
		return arr;
	}

	uint32_t parse_hex4() {
		if ((pos + 4) > src.size()) {
			throw std::runtime_error("JSON \\u 转义长度不足。");
		}
		uint32_t val = 0;
		for (int i = 0; i < 4; i++) {
			char c = src[pos++];
			val <<= 4;
			if ((c >= '0') && (c <= '9')) val |= static_cast<uint32_t>(c - '0');
			else if ((c >= 'a') && (c <= 'f')) val |= static_cast<uint32_t>(c - 'a' + 10);
			else if ((c >= 'A') && (c <= 'F')) val |= static_cast<uint32_t>(c - 'A' + 10);
			else throw std::runtime_error("JSON \\u 转义包含非法十六进制字符。");
		}
		return val;
	}

	static void append_utf8(std::string& out, uint32_t cp) {
		if (cp <= 0x7F) {
			out.push_back(static_cast<char>(cp));
		}
		else if (cp <= 0x7FF) {
			out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		}
		else if (cp <= 0xFFFF) {
			out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
			out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		}
		else if (cp <= 0x10FFFF) {
			out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
			out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		}
		else {
			throw std::runtime_error("无效的 Unicode 码点。");
		}
	}

	std::string parse_string() {
		pos++; // '"'
		std::string out;
		while (pos < src.size()) {
			char c = src[pos++];
			if (c == '"') {
				return out;
			}
			if (c == '\\') {
				if (pos >= src.size()) {
					throw std::runtime_error("JSON 字符串转义意外结束。");
				}
				char esc = src[pos++];
				switch (esc) {
				case '"': out.push_back('"'); break;
				case '\\': out.push_back('\\'); break;
				case '/': out.push_back('/'); break;
				case 'b': out.push_back('\b'); break;
				case 'f': out.push_back('\f'); break;
				case 'n': out.push_back('\n'); break;
				case 'r': out.push_back('\r'); break;
				case 't': out.push_back('\t'); break;
				case 'u': {
					uint32_t cp = parse_hex4();
					if ((cp >= 0xD800) && (cp <= 0xDBFF)) {
						if (((pos + 2) > src.size()) || (src[pos] != '\\') || (src[pos + 1] != 'u')) {
							throw std::runtime_error("JSON 缺少 UTF-16 低位代理对。");
						}
						pos += 2;
						uint32_t low = parse_hex4();
						if ((low < 0xDC00) || (low > 0xDFFF)) {
							throw std::runtime_error("JSON UTF-16 低位代理对非法。");
						}
						cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
					}
					append_utf8(out, cp);
					break;
				}
				default:
					throw std::runtime_error("JSON 字符串包含未知转义符。");
				}
			}
			else {
				out.push_back(c);
			}
		}
		throw std::runtime_error("JSON 字符串未闭合。");
	}

	JsonValue parse_number() {
		size_t start = pos;
		bool is_float = false;
		if (src[pos] == '-') pos++;
		while ((pos < src.size()) && (src[pos] >= '0') && (src[pos] <= '9')) pos++;
		if ((pos < src.size()) && (src[pos] == '.')) {
			is_float = true;
			pos++;
			while ((pos < src.size()) && (src[pos] >= '0') && (src[pos] <= '9')) pos++;
		}
		if ((pos < src.size()) && ((src[pos] == 'e') || (src[pos] == 'E'))) {
			is_float = true;
			pos++;
			if ((pos < src.size()) && ((src[pos] == '+') || (src[pos] == '-'))) pos++;
			while ((pos < src.size()) && (src[pos] >= '0') && (src[pos] <= '9')) pos++;
		}

		std::string token = src.substr(start, pos - start);
		if (is_float) {
			JsonValue v;
			v.type = JsonType::Double;
			v.double_val = std::stod(token);
			return v;
		}
		return JsonValue::make_int(std::stoll(token));
	}
};

class JsonWriter {
public:
	static std::string stringify(const JsonValue& value, int indent_spaces = 2) {
		std::string out;
		write_value(out, value, 0, indent_spaces);
		out.push_back('\n');
		return out;
	}

private:
	static void write_indent(std::string& out, int depth, int indent_spaces) {
		out.append(static_cast<size_t>(depth * indent_spaces), ' ');
	}

	static void write_string(std::string& out, const std::string& text) {
		out.push_back('"');
		for (unsigned char c : text) {
			switch (c) {
			case '"': out.append("\\\""); break;
			case '\\': out.append("\\\\"); break;
			case '\b': out.append("\\b"); break;
			case '\f': out.append("\\f"); break;
			case '\n': out.append("\\n"); break;
			case '\r': out.append("\\r"); break;
			case '\t': out.append("\\t"); break;
			default:
				if (c < 0x20) {
					static const char HEX[] = "0123456789abcdef";
					out.append("\\u00");
					out.push_back(HEX[(c >> 4) & 0x0F]);
					out.push_back(HEX[c & 0x0F]);
				}
				else {
					out.push_back(static_cast<char>(c));
				}
				break;
			}
		}
		out.push_back('"');
	}

	static void write_value(std::string& out, const JsonValue& v, int depth, int indent_spaces) {
		switch (v.type) {
		case JsonType::Null:
			out.append("null");
			break;
		case JsonType::Bool:
			out.append(v.bool_val ? "true" : "false");
			break;
		case JsonType::Int:
			out.append(std::to_string(v.int_val));
			break;
		case JsonType::Double:
			out.append(std::to_string(v.double_val));
			break;
		case JsonType::String:
			write_string(out, v.str_val);
			break;
		case JsonType::Array:
			if (v.array_val.empty()) {
				out.append("[]");
				return;
			}
			out.append("[\n");
			for (size_t i = 0; i < v.array_val.size(); i++) {
				write_indent(out, depth + 1, indent_spaces);
				write_value(out, v.array_val[i], depth + 1, indent_spaces);
				if ((i + 1) < v.array_val.size()) out.push_back(',');
				out.push_back('\n');
			}
			write_indent(out, depth, indent_spaces);
			out.push_back(']');
			break;
		case JsonType::Object:
			if (v.object_val.empty()) {
				out.append("{}");
				return;
			}
			out.append("{\n");
			for (size_t i = 0; i < v.object_val.size(); i++) {
				write_indent(out, depth + 1, indent_spaces);
				write_string(out, v.object_val[i].first);
				out.append(": ");
				write_value(out, v.object_val[i].second, depth + 1, indent_spaces);
				if ((i + 1) < v.object_val.size()) out.push_back(',');
				out.push_back('\n');
			}
			write_indent(out, depth, indent_spaces);
			out.push_back('}');
			break;
		}
	}
};

} // namespace secret_vault
