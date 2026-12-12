using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using SecretVault.Core.Crypto;
using SecretVault.Core.Services;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

string? input_path = null;
string? output_path = null;
bool interactive_mode = args.Length == 0;

for (int i = 0; i < args.Length; i++) {
	string arg = args[i];
	switch (arg) {
	case "-h":
	case "--help":
		PrintUsage();
		return 0;
	case "-i":
	case "--input":
		if ((i + 1) >= args.Length) {
			Console.Error.WriteLine("错误：--input 缺少文件路径参数。");
			return 2;
		}
		input_path = CleanPathInput(args[++i]);
		break;
	case "-o":
	case "--output":
		if ((i + 1) >= args.Length) {
			Console.Error.WriteLine("错误：--output 缺少输出路径参数。");
			return 2;
		}
		output_path = CleanPathInput(args[++i]);
		break;
	case "-p":
	case "--password":
	case "--passphrase":
		Console.Error.WriteLine("安全拒绝：禁止通过命令行参数明文传入主口令，请使用交互式隐藏输入或标准输入（stdin）。");
		return 2;
	default:
		if (arg.StartsWith("--password=", StringComparison.OrdinalIgnoreCase)
			|| arg.StartsWith("--passphrase=", StringComparison.OrdinalIgnoreCase)) {
			Console.Error.WriteLine("安全拒绝：禁止通过命令行参数明文传入主口令，请使用交互式隐藏输入或标准输入（stdin）。");
			return 2;
		}

		if ((input_path is null) && !arg.StartsWith('-')) {
			input_path = CleanPathInput(arg);
		}
		else {
			Console.Error.WriteLine($"错误：无法识别的参数 \"{arg}\"。使用 --help 查看帮助。");
			return 2;
		}
		break;
	}
}

if (string.IsNullOrWhiteSpace(input_path)) {
	string default_candidate = Path.Combine(AppContext.BaseDirectory, "vault.json");
	if (!File.Exists(default_candidate)) {
		string cwd_candidate = Path.Combine(Environment.CurrentDirectory, "vault.json");
		if (File.Exists(cwd_candidate)) {
			default_candidate = cwd_candidate;
		}
	}

	if (File.Exists(default_candidate)) {
		Console.Write($"请输入或拖入 vault.json 路径（直接回车使用 {default_candidate}）: ");
	}
	else {
		Console.Write("请输入或拖入 vault.json 路径: ");
	}

	string? raw_path = Console.ReadLine();
	input_path = string.IsNullOrWhiteSpace(raw_path) && File.Exists(default_candidate)
		? default_candidate
		: CleanPathInput(raw_path ?? string.Empty);
}

if (string.IsNullOrWhiteSpace(input_path) || !File.Exists(input_path)) {
	Console.Error.WriteLine($"错误：找不到加密库文件：{input_path}");
	PauseIfInteractive(interactive_mode);
	return 1;
}

char[]? passphrase_chars = null;
byte[]? json_bytes = null;

try {
	passphrase_chars = ReadPassphraseSecurely();
	if (passphrase_chars.Length == 0) {
		Console.Error.WriteLine("错误：主口令不能为空。");
		PauseIfInteractive(interactive_mode);
		return 1;
	}

	Console.Error.WriteLine("正在派生密钥并校验解密...");
	RecoveredVaultExport exported = VaultRecoveryService.DecryptVaultFile(input_path, passphrase_chars);

	var export_options = new JsonSerializerOptions {
		WriteIndented = true,
		Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
	};
	json_bytes = JsonSerializer.SerializeToUtf8Bytes(exported, export_options);

	if (interactive_mode && string.IsNullOrWhiteSpace(output_path) && !Console.IsInputRedirected) {
		Console.Write("请输入导出文件路径（例如 decrypted.json，直接回车则直接打印到控制台）: ");
		string? raw_out = Console.ReadLine();
		if (!string.IsNullOrWhiteSpace(raw_out)) {
			output_path = CleanPathInput(raw_out);
		}
	}

	if (!string.IsNullOrWhiteSpace(output_path)) {
		string full_out = Path.GetFullPath(output_path);
		string? out_dir = Path.GetDirectoryName(full_out);
		if (!string.IsNullOrEmpty(out_dir)) {
			Directory.CreateDirectory(out_dir);
		}

		File.WriteAllBytes(full_out, json_bytes);
		int item_count = exported.Groups.Sum(group => group.Items.Count);
		Console.Error.WriteLine($"还原成功！来源版本：v{exported.SourceVersion}，共 {exported.Groups.Count} 个分组、{item_count} 条记录。");
		Console.Error.WriteLine($"已写入明文文件：{full_out}");
		Console.Error.WriteLine("安全提醒：核对或迁移完成后，请务必手动彻底删除导出的明文 JSON 文件。");
	}
	else {
		Console.WriteLine(Encoding.UTF8.GetString(json_bytes));
	}

	PauseIfInteractive(interactive_mode);
	return 0;
}
catch (InvalidMasterPasswordException ex) {
	Console.Error.WriteLine($"解密失败：{ex.Message}");
	PauseIfInteractive(interactive_mode);
	return 3;
}
catch (Exception ex) {
	Console.Error.WriteLine($"还原失败：{ex.Message}");
	PauseIfInteractive(interactive_mode);
	return 1;
}
finally {
	if (passphrase_chars is not null) {
		Array.Clear(passphrase_chars);
	}
	if (json_bytes is not null) {
		CryptographicOperations.ZeroMemory(json_bytes);
	}
}

static void PrintUsage() {
	Console.WriteLine("SecretVault.Recovery - 最小只读还原工具（支持 v2 后量子格式与 v1 历史格式）");
	Console.WriteLine();
	Console.WriteLine("用法:");
	Console.WriteLine("  SecretVault.Recovery.exe                                         交互式启动");
	Console.WriteLine("  SecretVault.Recovery.exe --input <vault.json> [--output <out>]   命令行模式");
	Console.WriteLine();
	Console.WriteLine("选项:");
	Console.WriteLine("  -i, --input <path>   指定加密库文件路径（vault.json）");
	Console.WriteLine("  -o, --output <path>  指定明文 JSON 输出路径（省略时打印到标准输出）");
	Console.WriteLine("  -h, --help           显示此帮助信息");
	Console.WriteLine();
	Console.WriteLine("安全说明:");
	Console.WriteLine("  禁止通过命令行参数传入主口令；请通过隐藏回显交互输入或 stdin 管道提供主口令。");
}

static string CleanPathInput(string raw) {
	return raw.Trim().Trim('"').Trim('\'');
}

static char[] ReadPassphraseSecurely() {
	if (Console.IsInputRedirected) {
		string? line = Console.In.ReadLine();
		if (string.IsNullOrEmpty(line)) return [];
		if (line[0] == '\uFEFF') {
			line = line[1..];
		}
		return line.ToCharArray();
	}

	Console.Error.Write("请输入主口令（隐藏回显）: ");
	var buffer = new List<char>(64);
	while (true) {
		ConsoleKeyInfo key = Console.ReadKey(intercept: true);
		if (key.Key == ConsoleKey.Enter) {
			Console.Error.WriteLine();
			break;
		}

		if (key.Key == ConsoleKey.Backspace) {
			if (buffer.Count > 0) {
				buffer.RemoveAt(buffer.Count - 1);
			}
			continue;
		}

		if (!char.IsControl(key.KeyChar)) {
			buffer.Add(key.KeyChar);
		}
	}

	char[] result = buffer.ToArray();
	for (int i = 0; i < buffer.Count; i++) {
		buffer[i] = '\0';
	}
	buffer.Clear();
	return result;
}

static void PauseIfInteractive(bool is_interactive) {
	if (is_interactive && !Console.IsInputRedirected) {
		Console.Error.WriteLine();
		Console.Error.Write("按任意键退出...");
		Console.ReadKey(intercept: true);
	}
}
