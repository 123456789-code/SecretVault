using System.IO;
using System.Text.Json;

namespace SecretVault.Wpf.Services;

public sealed class AppSettings {
	public string VaultFilePath { get; set; } = GetDefaultVaultPath();
	public bool LaunchOnStartup { get; set; }
	public bool MinimizeToTrayOnClose { get; set; }
	public bool PreventScreenCapture { get; set; } = true;
	public int ClipboardAutoClearSeconds { get; set; } = 20;
	public int SessionTimeoutSeconds { get; set; } = 300;

	public static string AppDataFolder => Path.Combine(AppContext.BaseDirectory, "data");

	public static string SettingsFilePath => Path.Combine(AppDataFolder, "settings.json");

	public static string GetDefaultVaultPath() {
		return Path.Combine(AppDataFolder, "vault.json");
	}

	private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

	public static AppSettings Load() {
		try {
			if (File.Exists(SettingsFilePath)) {
				string json = File.ReadAllText(SettingsFilePath);
				AppSettings? settings = JsonSerializer.Deserialize<AppSettings>(json);
				if (settings is not null) {
					string default_vault = GetDefaultVaultPath();
					if (string.IsNullOrWhiteSpace(settings.VaultFilePath)
						|| (!File.Exists(settings.VaultFilePath) && File.Exists(default_vault))) {
						settings.VaultFilePath = default_vault;
					}
					if (settings.SessionTimeoutSeconds < 30) {
						settings.SessionTimeoutSeconds = 300;
					}
					return settings;
				}
			}
		}
		catch {
		}

		return new AppSettings();
	}

	public void Save() {
		Directory.CreateDirectory(AppDataFolder);
		string json = JsonSerializer.Serialize(this, JsonOptions);
		File.WriteAllText(SettingsFilePath, json);
	}
}
