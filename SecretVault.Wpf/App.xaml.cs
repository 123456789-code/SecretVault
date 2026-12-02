using System.Reflection;
using System.Windows;
using SecretVault.Wpf.Services;

namespace SecretVault.Wpf;

public partial class App : System.Windows.Application {
	private Mutex? RunningMutex;

	protected override void OnStartup(StartupEventArgs e) {
		if (e.Args.Any(arg => string.Equals(arg, "--version", StringComparison.OrdinalIgnoreCase))) {
			string? ver = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3);
			Console.WriteLine(ver ?? "1.0.2");
			Shutdown(0);
			return;
		}

		RunningMutex = new Mutex(initiallyOwned: true, name: @"Global\SecretVault.Running", out bool created_new);
		if (!created_new) {
			System.Windows.MessageBox.Show(
				"SecretVault 已在运行中（可检查系统托盘图标）。",
				"SecretVault",
				MessageBoxButton.OK,
				MessageBoxImage.Information);
			Shutdown(0);
			return;
		}

		base.OnStartup(e);

		bool start_minimized = e.Args.Any(arg =>
			string.Equals(arg, "--minimized", StringComparison.OrdinalIgnoreCase));

		AppSettings settings = AppSettings.Load();
		var main_window = new MainWindow(settings, start_minimized && settings.MinimizeToTrayOnClose);
		MainWindow = main_window;

		if (!(start_minimized && settings.MinimizeToTrayOnClose)) {
			main_window.Show();
		}
	}

	protected override void OnExit(ExitEventArgs e) {
		if (RunningMutex is not null) {
			try {
				RunningMutex.ReleaseMutex();
			}
			catch {
			}
			RunningMutex.Dispose();
			RunningMutex = null;
		}
		base.OnExit(e);
	}
}
