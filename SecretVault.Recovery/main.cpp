#include <conio.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "crypto_primitives.h"
#include "json_mini.h"
#include "vault_recovery.h"

using namespace std;
using namespace secret_vault;

namespace {

string wide_to_utf8(const wstring& wstr) {
	if (wstr.empty()) return "";
	int needed = WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
	if (needed <= 0) return "";
	string out(static_cast<size_t>(needed), '\0');
	WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), out.data(), needed, nullptr, nullptr);
	return out;
}

wstring utf8_to_wide(const string& str) {
	if (str.empty()) return L"";
	int needed = MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), nullptr, 0);
	if (needed <= 0) return L"";
	wstring out(static_cast<size_t>(needed), L'\0');
	MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), out.data(), needed);
	return out;
}

string clean_path_input(const string& raw) {
	size_t start = 0;
	size_t end = raw.size();
	while ((start < end) && ((raw[start] == ' ') || (raw[start] == '\t') || (raw[start] == '\r') || (raw[start] == '\n') || (raw[start] == '"') || (raw[start] == '\''))) {
		start++;
	}
	while ((end > start) && ((raw[end - 1] == ' ') || (raw[end - 1] == '\t') || (raw[end - 1] == '\r') || (raw[end - 1] == '\n') || (raw[end - 1] == '"') || (raw[end - 1] == '\''))) {
		end--;
	}
	return raw.substr(start, end - start);
}

bool starts_with_icase(const string& text, const string& prefix) {
	if (text.size() < prefix.size()) return false;
	for (size_t i = 0; i < prefix.size(); i++) {
		if (tolower(static_cast<unsigned char>(text[i])) != tolower(static_cast<unsigned char>(prefix[i]))) {
			return false;
		}
	}
	return true;
}

bool is_stdin_console() {
	HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
	if ((h_in == INVALID_HANDLE_VALUE) || (h_in == nullptr)) return false;
	DWORD mode = 0;
	return GetConsoleMode(h_in, &mode) != 0;
}

filesystem::path get_exe_directory() {
	wchar_t buf[MAX_PATH] = {};
	DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
	if (len == 0) return filesystem::current_path();
	return filesystem::path(wstring(buf, len)).parent_path();
}

string read_file_bytes_as_string(const filesystem::path& file_path) {
	ifstream ifs(file_path, ios::binary);
	if (!ifs) {
		throw runtime_error("无法打开加密库文件：" + wide_to_utf8(file_path.wstring()));
	}
	ostringstream oss;
	oss << ifs.rdbuf();
	return oss.str();
}

void write_file_bytes(const filesystem::path& file_path, const string& content) {
	if (file_path.has_parent_path()) {
		filesystem::create_directories(file_path.parent_path());
	}
	ofstream ofs(file_path, ios::binary | ios::trunc);
	if (!ofs) {
		throw runtime_error("无法写入输出文件：" + wide_to_utf8(file_path.wstring()));
	}
	ofs.write(content.data(), static_cast<streamsize>(content.size()));
	if (!ofs) {
		throw runtime_error("写入输出文件失败：" + wide_to_utf8(file_path.wstring()));
	}
}

string read_passphrase_securely() {
	if (!is_stdin_console()) {
		string line;
		if (!getline(cin, line)) return "";
		// 兼容 PowerShell 管道注入的 UTF-8 BOM
		if ((line.size() >= 3)
			&& (static_cast<uint8_t>(line[0]) == 0xEF)
			&& (static_cast<uint8_t>(line[1]) == 0xBB)
			&& (static_cast<uint8_t>(line[2]) == 0xBF)) {
			line.erase(0, 3);
		}
		if (!line.empty() && (line.back() == '\r')) {
			line.pop_back();
		}
		return line;
	}

	cerr << "请输入主口令（隐藏回显）: " << flush;
	HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
	DWORD old_mode = 0;
	GetConsoleMode(h_in, &old_mode);
	SetConsoleMode(h_in, old_mode & ~ENABLE_ECHO_INPUT);

	wstring wline;
	wchar_t ch = 0;
	DWORD read_count = 0;
	while (ReadConsoleW(h_in, &ch, 1, &read_count, nullptr) && (read_count == 1)) {
		if (ch == L'\r') continue;
		if (ch == L'\n') break;
		wline.push_back(ch);
	}

	SetConsoleMode(h_in, old_mode);
	cerr << "\n";

	string utf8_pass = wide_to_utf8(wline);
	if (!wline.empty()) {
		secure_zero_memory(wline.data(), wline.size() * sizeof(wchar_t));
		wline.clear();
	}
	return utf8_pass;
}

void pause_if_interactive(bool interactive) {
	if (interactive && is_stdin_console()) {
		cerr << "\n按任意键退出...";
		(void)_getwch();
	}
}

void print_usage() {
	cout << "SecretVault.Recovery - 零依赖原生 C++ 最小只读还原工具（v2 后量子对称加密）\n\n"
		<< "用法:\n"
		<< "  SecretVault.Recovery.exe                                         交互式启动\n"
		<< "  SecretVault.Recovery.exe --input <vault.json> [--output <out>]   命令行模式\n\n"
		<< "选项:\n"
		<< "  -i, --input <path>   指定加密库文件路径（vault.json）\n"
		<< "  -o, --output <path>  指定明文 JSON 输出路径（省略时打印到标准输出）\n"
		<< "  -h, --help           显示此帮助信息\n\n"
		<< "安全说明:\n"
		<< "  禁止通过命令行参数明文传入主口令；请通过隐藏回显交互输入或 stdin 管道提供主口令。\n";
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
	SetConsoleOutputCP(CP_UTF8);
	SetConsoleCP(CP_UTF8);

	vector<string> args;
	args.reserve(static_cast<size_t>(argc > 1 ? argc - 1 : 0));
	for (int i = 1; i < argc; i++) {
		args.push_back(wide_to_utf8(argv[i]));
	}

	string input_path_utf8;
	string output_path_utf8;
	bool interactive_mode = args.empty();

	for (size_t i = 0; i < args.size(); i++) {
		const string& arg = args[i];
		if ((arg == "-h") || (arg == "--help")) {
			print_usage();
			return 0;
		}
		if ((arg == "-i") || (arg == "--input")) {
			if ((i + 1) >= args.size()) {
				cerr << "错误：--input 缺少文件路径参数。\n";
				return 2;
			}
			input_path_utf8 = clean_path_input(args[++i]);
			continue;
		}
		if ((arg == "-o") || (arg == "--output")) {
			if ((i + 1) >= args.size()) {
				cerr << "错误：--output 缺少输出路径参数。\n";
				return 2;
			}
			output_path_utf8 = clean_path_input(args[++i]);
			continue;
		}
		if ((arg == "-p")
			|| (arg == "--password")
			|| (arg == "--passphrase")
			|| starts_with_icase(arg, "--password=")
			|| starts_with_icase(arg, "--passphrase=")) {
			cerr << "安全拒绝：禁止通过命令行参数明文传入主口令，请使用交互式隐藏输入或标准输入（stdin）。\n";
			return 2;
		}
		if (input_path_utf8.empty() && !arg.empty() && (arg[0] != '-')) {
			input_path_utf8 = clean_path_input(arg);
			continue;
		}

		cerr << "错误：无法识别的参数 \"" << arg << "\"。使用 --help 查看帮助。\n";
		return 2;
	}

	if (input_path_utf8.empty()) {
		filesystem::path exe_dir = get_exe_directory();
		filesystem::path candidate;
		for (const filesystem::path& probe : {
			exe_dir / L"vault.json",
			exe_dir.parent_path() / L"live" / L"vault.json",
			filesystem::current_path() / L"vault.json" }) {
			if (filesystem::is_regular_file(probe)) {
				candidate = probe;
				break;
			}
		}

		if (!candidate.empty()) {
			cout << "请输入或拖入 vault.json 路径（直接回车使用 " << wide_to_utf8(candidate.wstring()) << "）: " << flush;
		}
		else {
			cout << "请输入或拖入 vault.json 路径: " << flush;
		}

		string raw_line;
		getline(cin, raw_line);
		string cleaned = clean_path_input(raw_line);
		input_path_utf8 = (cleaned.empty() && !candidate.empty()) ? wide_to_utf8(candidate.wstring()) : cleaned;
	}

	filesystem::path input_path(utf8_to_wide(input_path_utf8));
	if (input_path_utf8.empty() || !filesystem::is_regular_file(input_path)) {
		cerr << "错误：找不到加密库文件：" << input_path_utf8 << "\n";
		pause_if_interactive(interactive_mode);
		return 1;
	}

	string passphrase;
	string exported_json_text;

	try {
		passphrase = read_passphrase_securely();
		if (passphrase.empty()) {
			cerr << "错误：主口令不能为空。\n";
			pause_if_interactive(interactive_mode);
			return 1;
		}

		cerr << "正在派生密钥并校验解密...\n";
		string vault_raw = read_file_bytes_as_string(input_path);
		RecoverySummary summary;
		JsonValue exported = decrypt_vault_v2_json(vault_raw, passphrase, summary);
		secure_zero_string(passphrase);

		exported_json_text = JsonWriter::stringify(exported, 2);

		if (interactive_mode && output_path_utf8.empty() && is_stdin_console()) {
			cout << "请输入导出文件路径（例如 decrypted.json，直接回车则直接打印到控制台）: " << flush;
			string raw_out;
			getline(cin, raw_out);
			output_path_utf8 = clean_path_input(raw_out);
		}

		if (!output_path_utf8.empty()) {
			filesystem::path out_path = filesystem::absolute(filesystem::path(utf8_to_wide(output_path_utf8)));
			write_file_bytes(out_path, exported_json_text);
			cerr << "还原成功！来源版本：v" << summary.source_version
				<< "，共 " << summary.group_count << " 个分组、" << summary.item_count << " 条记录。\n";
			cerr << "已写入明文文件：" << wide_to_utf8(out_path.wstring()) << "\n";
			cerr << "安全提醒：核对或迁移完成后，请务必手动彻底删除导出的明文 JSON 文件。\n";
		}
		else {
			cout << exported_json_text;
		}

		secure_zero_string(exported_json_text);
		pause_if_interactive(interactive_mode);
		return 0;
	}
	catch (const InvalidMasterPasswordError& ex) {
		secure_zero_string(passphrase);
		secure_zero_string(exported_json_text);
		cerr << "解密失败：" << ex.what() << "\n";
		pause_if_interactive(interactive_mode);
		return 3;
	}
	catch (const exception& ex) {
		secure_zero_string(passphrase);
		secure_zero_string(exported_json_text);
		cerr << "还原失败：" << ex.what() << "\n";
		pause_if_interactive(interactive_mode);
		return 1;
	}
}
