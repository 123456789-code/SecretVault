using System.Reflection;
using System.Threading;
using System.Windows;
using SecretVault.Wpf.Services;

namespace SecretVault.Wpf;

public partial class App : System.Windows.Application
{
    private Mutex? _runningMutex;

    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args.Any(a => string.Equals(a, "--version", StringComparison.OrdinalIgnoreCase)))
        {
            string? ver = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3);
            Console.WriteLine(ver ?? "1.0.0");
            Shutdown(0);
            return;
        }

        _runningMutex = new Mutex(initiallyOwned: true, name: @"Global\SecretVault.Running", out bool createdNew);
        if (!createdNew)
        {
            System.Windows.MessageBox.Show(
                "SecretVault 已在运行中（可检查系统托盘图标）。",
                "SecretVault",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            Shutdown(0);
            return;
        }

        base.OnStartup(e);

        bool startMinimized = e.Args.Any(a =>
            string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));

        var settings = AppSettings.Load();
        var mainWindow = new MainWindow(settings, startMinimized && settings.MinimizeToTrayOnClose);
        MainWindow = mainWindow;

        if (!(startMinimized && settings.MinimizeToTrayOnClose))
        {
            mainWindow.Show();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        if (_runningMutex is not null)
        {
            try { _runningMutex.ReleaseMutex(); } catch { }
            _runningMutex.Dispose();
            _runningMutex = null;
        }
        base.OnExit(e);
    }
}
