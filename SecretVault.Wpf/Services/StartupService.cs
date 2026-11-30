using System.IO;
using Microsoft.Win32;

namespace SecretVault.Wpf.Services;

public static class StartupService
{
    private const string RunRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "SecretVault";

    /// <summary>
    /// 读取注册表中当前登记的自启可执行文件路径（若未登记则返回 null）。
    /// </summary>
    public static string? GetRegisteredExecutablePath()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunRegistryPath, writable: false);
        if (key?.GetValue(ValueName) is not string raw || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith('"'))
        {
            int endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
            {
                return trimmed[1..endQuote];
            }
        }

        int firstSpace = trimmed.IndexOf(' ');
        return firstSpace > 0 ? trimmed[..firstSpace] : trimmed;
    }

    /// <summary>
    /// 仅当注册表中的自启路径精确指向当前正在运行的 EXE 时返回 true。
    /// </summary>
    public static bool IsEnabledForCurrentExe()
    {
        string? registered = GetRegisteredExecutablePath();
        string? current = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(registered) || string.IsNullOrWhiteSpace(current))
        {
            return false;
        }

        return string.Equals(
            Path.GetFullPath(registered),
            Path.GetFullPath(current),
            StringComparison.OrdinalIgnoreCase);
    }

    public static void SetEnabled(bool enabled)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunRegistryPath, writable: true)
                        ?? Registry.CurrentUser.CreateSubKey(RunRegistryPath);

        if (enabled)
        {
            string? exePath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                key.SetValue(ValueName, $"\"{Path.GetFullPath(exePath)}\" --minimized");
            }
        }
        else
        {
            if (IsEnabledForCurrentExe())
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
            }
        }
    }
}
