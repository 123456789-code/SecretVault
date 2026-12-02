using System.IO;
using Microsoft.Win32;

namespace SecretVault.Wpf.Services;

public static class StartupService {
	private const string RUN_REGISTRY_PATH = @"Software\Microsoft\Windows\CurrentVersion\Run";
	private const string VALUE_NAME = "SecretVault";

	/// <summary>
	/// 读取注册表中当前登记的自启可执行文件路径（若未登记则返回 null）。
	/// </summary>
	public static string? GetRegisteredExecutablePath() {
		using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RUN_REGISTRY_PATH, writable: false);
		if ((key?.GetValue(VALUE_NAME) is not string raw) || string.IsNullOrWhiteSpace(raw)) {
			return null;
		}

		string trimmed = raw.Trim();
		if (trimmed.StartsWith('"')) {
			int end_quote = trimmed.IndexOf('"', 1);
			if (end_quote > 1) {
				return trimmed[1..end_quote];
			}
		}

		int first_space = trimmed.IndexOf(' ');
		return first_space > 0 ? trimmed[..first_space] : trimmed;
	}

	/// <summary>
	/// 仅当注册表中的自启路径精确指向当前正在运行的 EXE 时返回 true。
	/// </summary>
	public static bool IsEnabledForCurrentExe() {
		string? registered = GetRegisteredExecutablePath();
		string? current = Environment.ProcessPath;
		if (string.IsNullOrWhiteSpace(registered) || string.IsNullOrWhiteSpace(current)) {
			return false;
		}

		return string.Equals(
			Path.GetFullPath(registered),
			Path.GetFullPath(current),
			StringComparison.OrdinalIgnoreCase);
	}

	public static void SetEnabled(bool enabled) {
		using RegistryKey key = Registry.CurrentUser.OpenSubKey(RUN_REGISTRY_PATH, writable: true)
			?? Registry.CurrentUser.CreateSubKey(RUN_REGISTRY_PATH);

		if (enabled) {
			string? exe_path = Environment.ProcessPath;
			if (!string.IsNullOrWhiteSpace(exe_path)) {
				key.SetValue(VALUE_NAME, $"\"{Path.GetFullPath(exe_path)}\" --minimized");
			}
		}
		else {
			if (IsEnabledForCurrentExe()) {
				key.DeleteValue(VALUE_NAME, throwOnMissingValue: false);
			}
		}
	}
}
