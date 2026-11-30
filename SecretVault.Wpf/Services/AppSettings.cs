using System.IO;
using System.Text.Json;

namespace SecretVault.Wpf.Services;

public sealed class AppSettings
{
    public string VaultFilePath { get; set; } = GetDefaultVaultPath();
    public bool LaunchOnStartup { get; set; }
    public bool MinimizeToTrayOnClose { get; set; }
    public bool PreventScreenCapture { get; set; } = true;
    public int ClipboardAutoClearSeconds { get; set; } = 20;
    public int SessionTimeoutSeconds { get; set; } = 300;

    public static string AppDataFolder =>
        Path.Combine(AppContext.BaseDirectory, "data");

    public static string SettingsFilePath => Path.Combine(AppDataFolder, "settings.json");

    public static string GetDefaultVaultPath() => Path.Combine(AppDataFolder, "vault.json");

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(SettingsFilePath))
            {
                string json = File.ReadAllText(SettingsFilePath);
                var settings = JsonSerializer.Deserialize<AppSettings>(json);
                if (settings is not null)
                {
                    string defaultVault = GetDefaultVaultPath();
                    if (string.IsNullOrWhiteSpace(settings.VaultFilePath) ||
                        (!File.Exists(settings.VaultFilePath) && File.Exists(defaultVault)))
                    {
                        settings.VaultFilePath = defaultVault;
                    }
                    if (settings.SessionTimeoutSeconds < 30)
                    {
                        settings.SessionTimeoutSeconds = 300;
                    }
                    return settings;
                }
            }
        }
        catch
        {
            // Fall back to defaults if settings file is corrupted.
        }

        return new AppSettings();
    }

    public void Save()
    {
        Directory.CreateDirectory(AppDataFolder);
        string json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(SettingsFilePath, json);
    }
}
