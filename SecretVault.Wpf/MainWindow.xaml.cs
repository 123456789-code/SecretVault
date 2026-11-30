using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Services;
using SecretVault.Wpf.Dialogs;
using SecretVault.Wpf.Services;
using SecretVault.Wpf.ViewModels;
using WinForms = System.Windows.Forms;
using WpfApp = System.Windows.Application;
using WpfMessageBox = System.Windows.MessageBox;

namespace SecretVault.Wpf;

public partial class MainWindow : Window
{
    private readonly AppSettings _settings;
    private readonly VaultService _vaultService = new();
    private readonly SecureClipboardService _clipboard = new();
    private readonly DispatcherTimer _sessionTimer;
    private readonly DispatcherTimer _toastTimer;
    private readonly DispatcherTimer _cooldownTimer;
    private readonly ObservableCollection<SecretItemRowViewModel> _detailRows = [];

    private WinForms.NotifyIcon? _trayIcon;
    private bool _isExplicitExit;

    private string? _pendingAuthGroupId;
    private string? _activeGroupId;
    private DateTimeOffset _sessionExpiresAtUtc;
    private int _consecutiveAuthFailures;
    private DateTimeOffset _authCooldownUntilUtc;

    public MainWindow(AppSettings settings, bool startHiddenInTray)
    {
        InitializeComponent();
        _settings = settings;

        DetailItemsControl.ItemsSource = _detailRows;

        _sessionTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _sessionTimer.Tick += SessionTimer_Tick;

        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3.5) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            ToastBanner.Visibility = Visibility.Collapsed;
        };

        _cooldownTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _cooldownTimer.Tick += CooldownTimer_Tick;

        InitializeTrayIcon();

        Deactivated += (_, _) => HideAllRevealedSecrets();
        SystemEvents.SessionSwitch += SystemEvents_SessionSwitch;

        LoadOrShowSetup();

        if (startHiddenInTray)
        {
            Hide();
        }
    }

    private void LoadOrShowSetup()
    {
        if (File.Exists(_settings.VaultFilePath))
        {
            try
            {
                _vaultService.LoadVault(_settings.VaultFilePath);
                ShowHomePage();
                return;
            }
            catch (Exception ex)
            {
                WpfMessageBox.Show(this, $"无法加载加密库文件：{ex.Message}", "加载失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        SwitchPage(SetupPage);
        SetupPasswordBox.Focus();
    }

    private void SwitchPage(UIElement target)
    {
        SetupPage.Visibility = target == SetupPage ? Visibility.Visible : Visibility.Collapsed;
        HomePage.Visibility = target == HomePage ? Visibility.Visible : Visibility.Collapsed;
        AuthPage.Visibility = target == AuthPage ? Visibility.Visible : Visibility.Collapsed;
        DetailPage.Visibility = target == DetailPage ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = target == SettingsPage ? Visibility.Visible : Visibility.Collapsed;

        bool protectCapture = target == DetailPage && _settings.PreventScreenCapture;
        WindowSecurityService.SetScreenCaptureProtection(this, protectCapture);
    }

    // ==================== 首次初始化 ====================

    private async void SetupCreate_Click(object sender, RoutedEventArgs e)
    {
        string pass = SetupPasswordBox.Password;
        string confirm = SetupConfirmBox.Password;

        if (string.IsNullOrWhiteSpace(pass) || pass.Length < 6)
        {
            WpfMessageBox.Show(this, "主口令至少需要 6 位字符，建议使用便于记忆的高强度短语。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!string.Equals(pass, confirm, StringComparison.Ordinal))
        {
            WpfMessageBox.Show(this, "两次输入的主口令不一致。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SetupCreateButton.IsEnabled = false;
        SetupCreateButton.Content = "正在生成密钥对与封装私钥...";

        try
        {
            await Task.Run(() => _vaultService.InitializeNewVault(_settings.VaultFilePath, pass));
            SetupPasswordBox.Clear();
            SetupConfirmBox.Clear();
            _settings.Save();
            ShowHomePage();
            ShowToast("加密库已创建（ECDH P-256 + Argon2id + AES-256-GCM）");
        }
        catch (Exception ex)
        {
            WpfMessageBox.Show(this, $"初始化失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            SetupCreateButton.IsEnabled = true;
            SetupCreateButton.Content = "创建加密库并进入";
        }
    }

    private void SetupOpenExisting_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择已有的 SecretVault 加密库文件",
            Filter = "JSON 文件 (*.json)|*.json|所有文件 (*.*)|*.*"
        };

        if (dialog.ShowDialog(this) == true)
        {
            try
            {
                _vaultService.LoadVault(dialog.FileName);
                _settings.VaultFilePath = dialog.FileName;
                _settings.Save();
                ShowHomePage();
                ShowToast("已加载本地加密库");
            }
            catch (Exception ex)
            {
                WpfMessageBox.Show(this, $"无法读取该文件：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    // ==================== 主页面 (一级词条) ====================

    private void ShowHomePage()
    {
        InvalidateActiveSession();
        RefreshGroupList();
        SwitchPage(HomePage);
    }

    private void RefreshGroupList()
    {
        string query = GroupSearchBox.Text?.Trim() ?? string.Empty;
        var filtered = _vaultService.Groups
            .Where(g => string.IsNullOrEmpty(query) || g.Title.Contains(query, StringComparison.OrdinalIgnoreCase))
            .OrderBy(g => g.Title, StringComparer.CurrentCultureIgnoreCase)
            .Select(g => new GroupCardViewModel
            {
                Id = g.Id,
                Title = g.Title,
                ItemCount = g.Items.Count,
                UpdatedAtLocal = g.UpdatedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
            })
            .ToList();

        GroupsItemsControl.ItemsSource = filtered;
        EmptyGroupsHint.Visibility = filtered.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void GroupSearchBox_TextChanged(object sender, TextChangedEventArgs e) => RefreshGroupList();

    private void AddGroup_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new TextPromptDialog("新建一级词条", "请输入一级词条名称（如 Google、Github、Steam）：")
        {
            Owner = this
        };

        if (dialog.ShowDialog() == true)
        {
            _vaultService.AddGroup(dialog.ResultText);
            RefreshGroupList();
            ShowToast($"已新建词条「{dialog.ResultText}」");
        }
    }

    private void RenameGroup_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (sender is not System.Windows.Controls.Button { Tag: string groupId }) return;
        var group = _vaultService.Groups.FirstOrDefault(g => g.Id == groupId);
        if (group is null) return;

        var dialog = new TextPromptDialog("重命名一级词条", "请输入新的词条名称：", group.Title)
        {
            Owner = this
        };

        if (dialog.ShowDialog() == true)
        {
            _vaultService.RenameGroup(groupId, dialog.ResultText);
            RefreshGroupList();
            ShowToast("已重命名");
        }
    }

    private void DeleteGroup_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (sender is not System.Windows.Controls.Button { Tag: string groupId }) return;
        var group = _vaultService.Groups.FirstOrDefault(g => g.Id == groupId);
        if (group is null) return;

        var confirm = WpfMessageBox.Show(
            this,
            $"确定要删除一级词条「{group.Title}」及其内部全部 {group.Items.Count} 条加密记录吗？此操作不可撤销。",
            "确认删除",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm == MessageBoxResult.Yes)
        {
            _vaultService.DeleteGroup(groupId);
            RefreshGroupList();
            ShowToast($"已删除「{group.Title}」");
        }
    }

    private void GroupCard_Click(object sender, MouseButtonEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: GroupCardViewModel card })
        {
            OpenAuthPage(card.Id, expiredNotice: false);
        }
    }

    // ==================== 鉴权拦截页 ====================

    private void OpenAuthPage(string groupId, bool expiredNotice)
    {
        var group = _vaultService.Groups.FirstOrDefault(g => g.Id == groupId);
        if (group is null)
        {
            ShowHomePage();
            return;
        }

        _pendingAuthGroupId = groupId;
        AuthTitleText.Text = $"解锁「{group.Title}」";
        AuthSubtitleText.Text = expiredNotice
            ? "已超过 5 分钟绝对安全时限，界面已自动锁定。请重新输入主口令继续查看。"
            : "请输入仅记录在您大脑中的主口令。解锁后绝对 5 分钟失效，退回主页面即刻锁定。";
        AuthErrorText.Visibility = Visibility.Collapsed;
        AuthPasswordBox.Clear();

        SwitchPage(AuthPage);
        AuthPasswordBox.Focus();
    }

    private void AuthPasswordBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            AuthUnlock_Click(sender, e);
        }
        else if (e.Key == Key.Escape)
        {
            AuthCancel_Click(sender, e);
        }
    }

    private void AuthCancel_Click(object sender, RoutedEventArgs e)
    {
        _pendingAuthGroupId = null;
        AuthPasswordBox.Clear();
        ShowHomePage();
    }

    private async void AuthUnlock_Click(object sender, RoutedEventArgs e)
    {
        if (_pendingAuthGroupId is null) return;
        if (IsInAuthCooldown())
        {
            UpdateCooldownUi();
            return;
        }

        string pass = AuthPasswordBox.Password;
        if (string.IsNullOrEmpty(pass))
        {
            ShowAuthError("请输入主口令。");
            return;
        }

        string targetGroupId = _pendingAuthGroupId;
        AuthUnlockButton.IsEnabled = false;
        AuthUnlockButton.Content = "验证中...";
        AuthErrorText.Visibility = Visibility.Collapsed;

        try
        {
            var decryptedItems = await Task.Run(() => _vaultService.UnlockGroup(targetGroupId, pass));
            _consecutiveAuthFailures = 0;
            _authCooldownUntilUtc = DateTimeOffset.MinValue;
            _cooldownTimer.Stop();
            AuthPasswordBox.Clear();
            EnterDetailPage(targetGroupId, decryptedItems);
        }
        catch (InvalidMasterPasswordException)
        {
            _consecutiveAuthFailures++;
            int cooldownSeconds = _consecutiveAuthFailures switch
            {
                <= 2 => 0,
                3 => 3,
                4 => 8,
                5 => 15,
                _ => 30
            };

            if (cooldownSeconds > 0)
            {
                _authCooldownUntilUtc = DateTimeOffset.UtcNow.AddSeconds(cooldownSeconds);
                _cooldownTimer.Start();
                ShowAuthError($"主口令连续错误 {_consecutiveAuthFailures} 次，请等待 {cooldownSeconds} 秒后重试。");
            }
            else
            {
                ShowAuthError("主口令错误，请重试。");
            }

            AuthPasswordBox.SelectAll();
            AuthPasswordBox.Focus();
        }
        catch (Exception ex)
        {
            ShowAuthError($"解密失败：{ex.Message}");
        }
        finally
        {
            if (IsInAuthCooldown())
            {
                UpdateCooldownUi();
            }
            else
            {
                AuthUnlockButton.IsEnabled = true;
                AuthUnlockButton.Content = "验证并解锁";
            }
        }
    }

    private bool IsInAuthCooldown() => DateTimeOffset.UtcNow < _authCooldownUntilUtc;

    private void CooldownTimer_Tick(object? sender, EventArgs e) => UpdateCooldownUi();

    private void UpdateCooldownUi()
    {
        TimeSpan left = _authCooldownUntilUtc - DateTimeOffset.UtcNow;
        if (left <= TimeSpan.Zero)
        {
            _cooldownTimer.Stop();
            AuthUnlockButton.IsEnabled = true;
            AuthUnlockButton.Content = "验证并解锁";
            return;
        }

        int sec = (int)Math.Ceiling(left.TotalSeconds);
        AuthUnlockButton.IsEnabled = false;
        AuthUnlockButton.Content = $"冷却中 ({sec}s)...";
    }

    private void ShowAuthError(string message)
    {
        AuthErrorText.Text = message;
        AuthErrorText.Visibility = Visibility.Visible;
    }

    // ==================== 详情页 (绝对 5 分钟倒计时 + 按住查看) ====================

    private void EnterDetailPage(string groupId, List<DecryptedSecretItem> items)
    {
        var group = _vaultService.Groups.FirstOrDefault(g => g.Id == groupId);
        if (group is null)
        {
            ShowHomePage();
            return;
        }

        _activeGroupId = groupId;
        DetailGroupTitleText.Text = group.Title;

        _detailRows.Clear();
        foreach (var item in items)
        {
            _detailRows.Add(new SecretItemRowViewModel(item));
        }

        EmptyDetailHint.Visibility = _detailRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        // 启动绝对 5 分钟倒计时
        _sessionExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(_settings.SessionTimeoutSeconds);
        UpdateCountdownDisplay();
        _sessionTimer.Start();

        SwitchPage(DetailPage);
    }

    private void SessionTimer_Tick(object? sender, EventArgs e)
    {
        if (_activeGroupId is null)
        {
            _sessionTimer.Stop();
            return;
        }

        TimeSpan remaining = _sessionExpiresAtUtc - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero)
        {
            string expiredGroupId = _activeGroupId;
            InvalidateActiveSession();
            OpenAuthPage(expiredGroupId, expiredNotice: true);
            return;
        }

        UpdateCountdownDisplay();
    }

    private void UpdateCountdownDisplay()
    {
        TimeSpan remaining = _sessionExpiresAtUtc - DateTimeOffset.UtcNow;
        if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;

        CountdownText.Text = $"⏱ {(int)remaining.TotalMinutes:00}:{remaining.Seconds:00}";

        if (remaining.TotalSeconds <= 30)
        {
            CountdownBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(120, 53, 15));
            CountdownBadge.BorderBrush = (System.Windows.Media.Brush)FindResource("WarningBrush");
            CountdownText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(254, 243, 199));
        }
        else
        {
            CountdownBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(19, 78, 74));
            CountdownBadge.BorderBrush = (System.Windows.Media.Brush)FindResource("AccentBrush");
            CountdownText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(167, 243, 208));
        }
    }

    private void DetailBack_Click(object sender, RoutedEventArgs e)
    {
        // 主动退回主界面立刻导致当前鉴权失效
        ShowHomePage();
    }

    private void InvalidateActiveSession()
    {
        _sessionTimer.Stop();
        HideAllRevealedSecrets();
        _detailRows.Clear();
        _activeGroupId = null;
        _pendingAuthGroupId = null;
    }

    private void HideAllRevealedSecrets()
    {
        foreach (var row in _detailRows)
        {
            row.IsRevealed = false;
        }
    }

    // 按住查看事件处理
    private void SecretRevealArea_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SecretItemRowViewModel row } element)
        {
            row.IsRevealed = true;
            element.CaptureMouse();
            e.Handled = true;
        }
    }

    private void SecretRevealArea_MouseUp(object sender, MouseButtonEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SecretItemRowViewModel row } element)
        {
            row.IsRevealed = false;
            if (element.IsMouseCaptured)
            {
                element.ReleaseMouseCapture();
            }
            e.Handled = true;
        }
    }

    private void SecretRevealArea_LostCapture(object sender, System.Windows.Input.MouseEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SecretItemRowViewModel row })
        {
            row.IsRevealed = false;
        }
    }

    // 二级词条 CRUD（使用公钥加密写入，无需私钥）
    private void AddSecretItem_Click(object sender, RoutedEventArgs e)
    {
        if (_activeGroupId is null) return;

        var dialog = new ItemEditorDialog { Owner = this };
        if (dialog.ShowDialog() == true && dialog.ResultPayload is not null)
        {
            var encrypted = _vaultService.AddItem(_activeGroupId, dialog.ResultPayload);
            _detailRows.Add(new SecretItemRowViewModel(new DecryptedSecretItem
            {
                Id = encrypted.Id,
                UpdatedAt = encrypted.UpdatedAt,
                Payload = dialog.ResultPayload
            }));
            EmptyDetailHint.Visibility = Visibility.Collapsed;
            ShowToast("已使用公钥加密保存新词条");
        }
    }

    private void EditSecretItem_Click(object sender, RoutedEventArgs e)
    {
        if (_activeGroupId is null) return;
        if (sender is not System.Windows.Controls.Button { Tag: SecretItemRowViewModel row }) return;

        var dialog = new ItemEditorDialog(row.Item.Payload) { Owner = this };
        if (dialog.ShowDialog() == true && dialog.ResultPayload is not null)
        {
            _vaultService.UpdateItem(_activeGroupId, row.Id, dialog.ResultPayload);
            int idx = _detailRows.IndexOf(row);
            if (idx >= 0)
            {
                _detailRows[idx] = new SecretItemRowViewModel(new DecryptedSecretItem
                {
                    Id = row.Id,
                    UpdatedAt = DateTimeOffset.UtcNow,
                    Payload = dialog.ResultPayload
                });
            }
            ShowToast("已重新生成临时密钥并加密更新");
        }
    }

    private void DeleteSecretItem_Click(object sender, RoutedEventArgs e)
    {
        if (_activeGroupId is null) return;
        if (sender is not System.Windows.Controls.Button { Tag: SecretItemRowViewModel row }) return;

        var confirm = WpfMessageBox.Show(
            this,
            $"确定删除二级词条「{row.Label}」吗？",
            "确认删除",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm == MessageBoxResult.Yes)
        {
            _vaultService.DeleteItem(_activeGroupId, row.Id);
            _detailRows.Remove(row);
            EmptyDetailHint.Visibility = _detailRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            ShowToast("已删除二级词条");
        }
    }

    private void CopySecretItem_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: SecretItemRowViewModel row } btn) return;
        var payload = row.Item.Payload;

        if (payload.Kind == SecretItemKind.Single)
        {
            CopySensitiveWithToast(payload.FormatForCopy(), row.Label);
            return;
        }

        // 多码列表或键值对：提供快捷菜单，既可复制全部也可防窥复制单项
        var menu = new System.Windows.Controls.ContextMenu();

        var copyAll = new System.Windows.Controls.MenuItem { Header = "复制全部内容" };
        copyAll.Click += (_, _) => CopySensitiveWithToast(payload.FormatForCopy(), row.Label);
        menu.Items.Add(copyAll);
        menu.Items.Add(new Separator());

        if (payload.Kind == SecretItemKind.CodeList && payload.Values is not null)
        {
            for (int i = 0; i < payload.Values.Count; i++)
            {
                int index = i;
                string val = payload.Values[i];
                var item = new System.Windows.Controls.MenuItem { Header = $"仅复制第 {index + 1} 条恢复码" };
                item.Click += (_, _) => CopySensitiveWithToast(val, $"{row.Label} #{index + 1}");
                menu.Items.Add(item);
            }
        }
        else if (payload.Kind == SecretItemKind.KeyValue && payload.Fields is not null)
        {
            foreach (var field in payload.Fields)
            {
                var captured = field;
                var item = new System.Windows.Controls.MenuItem { Header = $"仅复制字段：{captured.Key}" };
                item.Click += (_, _) => CopySensitiveWithToast(captured.Value, captured.Key);
                menu.Items.Add(item);
            }
        }

        menu.PlacementTarget = btn;
        menu.IsOpen = true;
    }

    private void CopySensitiveWithToast(string text, string label)
    {
        _clipboard.CopySensitiveText(text, _settings.ClipboardAutoClearSeconds);
        ShowToast($"已安全复制「{label}」（屏蔽 Win+V 历史，{_settings.ClipboardAutoClearSeconds} 秒后自动清空）");
    }

    // ==================== 设置页面 ====================

    private void OpenSettings_Click(object sender, RoutedEventArgs e)
    {
        InvalidateActiveSession();

        RefreshStartupStatusUi();
        TrayCheckBox.IsChecked = _settings.MinimizeToTrayOnClose;
        ScreenCaptureCheckBox.IsChecked = _settings.PreventScreenCapture;
        VaultPathText.Text = $"当前加密库路径：{_settings.VaultFilePath}";

        OldPassBox.Clear();
        NewPassBox.Clear();
        ConfirmNewPassBox.Clear();

        SwitchPage(SettingsPage);
    }

    private void RefreshStartupStatusUi()
    {
        bool enabledHere = StartupService.IsEnabledForCurrentExe();
        string? registeredPath = StartupService.GetRegisteredExecutablePath();

        StartupCheckBox.IsChecked = enabledHere;
        if (enabledHere)
        {
            StartupStatusText.Text = $"已绑定当前程序：{registeredPath}";
        }
        else if (!string.IsNullOrWhiteSpace(registeredPath))
        {
            StartupStatusText.Text = $"当前自启指向另一路径（勾选可切换为当前程序）：{registeredPath}";
        }
        else
        {
            StartupStatusText.Text = "当前未启用开机自启。";
        }
    }

    private void SettingsBack_Click(object sender, RoutedEventArgs e) => ShowHomePage();

    private void StartupCheckBox_Click(object sender, RoutedEventArgs e)
    {
        bool enable = StartupCheckBox.IsChecked == true;
        try
        {
            StartupService.SetEnabled(enable);
            _settings.LaunchOnStartup = enable;
            _settings.Save();
            RefreshStartupStatusUi();
            ShowToast(enable ? "已将开机自启绑定到当前程序" : "已关闭当前程序的开机自启");
        }
        catch (Exception ex)
        {
            RefreshStartupStatusUi();
            WpfMessageBox.Show(this, $"设置开机自启失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void TrayCheckBox_Click(object sender, RoutedEventArgs e)
    {
        _settings.MinimizeToTrayOnClose = TrayCheckBox.IsChecked == true;
        _settings.Save();
        ShowToast(_settings.MinimizeToTrayOnClose ? "关闭窗口时将自动锁定并驻留托盘" : "关闭窗口时将直接退出程序");
    }

    private void ScreenCaptureCheckBox_Click(object sender, RoutedEventArgs e)
    {
        _settings.PreventScreenCapture = ScreenCaptureCheckBox.IsChecked == true;
        _settings.Save();
        ShowToast(_settings.PreventScreenCapture ? "已开启详情页防截屏保护" : "已关闭详情页防截屏保护");
    }

    private void ImportLegacyJson_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择旧版明文 JSON 文件进行加密导入",
            Filter = "JSON 文件 (*.json)|*.json|所有文件 (*.*)|*.*"
        };

        if (dialog.ShowDialog(this) != true) return;

        try
        {
            var result = _vaultService.ImportLegacyJson(dialog.FileName);
            WpfMessageBox.Show(
                this,
                $"导入完成！\n\n新增一级词条：{result.GroupsAdded} 个\n合并已有词条：{result.GroupsMerged} 个\n已加密写入二级记录：{result.ItemsImported} 条\n\n提示：原明文 JSON 文件未被修改，确认无误后请手动安全删除原明文文件。",
                "导入成功",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            WpfMessageBox.Show(this, $"导入失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ExportBackup_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "导出加密库备份",
            FileName = $"SecretVault_Backup_{DateTime.Now:yyyyMMdd_HHmm}.json",
            Filter = "JSON 文件 (*.json)|*.json"
        };

        if (dialog.ShowDialog(this) == true)
        {
            _vaultService.ExportVaultCopy(dialog.FileName);
            ShowToast("已导出加密库备份");
        }
    }

    private void OpenVaultFolder_Click(object sender, RoutedEventArgs e)
    {
        string? dir = Path.GetDirectoryName(_settings.VaultFilePath);
        if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", dir) { UseShellExecute = true });
        }
    }

    private void CopyPublicKey_Click(object sender, RoutedEventArgs e)
    {
        string pem = _vaultService.ExportPublicKeyPem();
        System.Windows.Clipboard.SetText(pem);
        ShowToast("已复制本地公钥 PEM");
    }

    private async void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        string oldPass = OldPassBox.Password;
        string newPass = NewPassBox.Password;
        string confirm = ConfirmNewPassBox.Password;

        if (string.IsNullOrEmpty(oldPass) || string.IsNullOrWhiteSpace(newPass) || newPass.Length < 6)
        {
            WpfMessageBox.Show(this, "请填写当前主口令，并确保新主口令不少于 6 位。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!string.Equals(newPass, confirm, StringComparison.Ordinal))
        {
            WpfMessageBox.Show(this, "两次输入的新主口令不一致。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        ChangePassButton.IsEnabled = false;
        ChangePassButton.Content = "重新封装私钥中...";

        try
        {
            await Task.Run(() => _vaultService.ChangeMasterPassphrase(oldPass, newPass));
            OldPassBox.Clear();
            NewPassBox.Clear();
            ConfirmNewPassBox.Clear();
            ShowToast("主口令已更新（私钥已重新封装）");
        }
        catch (InvalidMasterPasswordException)
        {
            WpfMessageBox.Show(this, "当前主口令错误。", "验证失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (Exception ex)
        {
            WpfMessageBox.Show(this, $"修改失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            ChangePassButton.IsEnabled = true;
            ChangePassButton.Content = "更新主口令";
        }
    }

    // ==================== 系统托盘与生命周期安全 ====================

    private void InitializeTrayIcon()
    {
        var menu = new WinForms.ContextMenuStrip();
        menu.Items.Add("打开主界面", null, (_, _) => RestoreFromTray());
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add("彻底退出", null, (_, _) => ExitApplication());

        _trayIcon = new WinForms.NotifyIcon
        {
            Icon = CreateLockTrayIcon(),
            Text = "SecretVault",
            Visible = true,
            ContextMenuStrip = menu
        };
        _trayIcon.DoubleClick += (_, _) => RestoreFromTray();
    }

    private void RestoreFromTray()
    {
        Dispatcher.Invoke(() =>
        {
            Show();
            WindowState = WindowState.Normal;
            Activate();
        });
    }

    private void ExitApplication()
    {
        _isExplicitExit = true;
        InvalidateActiveSession();
        Close();
        WpfApp.Current.Shutdown();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        // 无论是否驻留托盘，关闭窗口一律立刻清空任何已解锁的详情页会话
        if (_activeGroupId is not null || DetailPage.Visibility == Visibility.Visible)
        {
            ShowHomePage();
        }

        if (!_isExplicitExit && _settings.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        SystemEvents.SessionSwitch -= SystemEvents_SessionSwitch;
        _clipboard.Dispose();
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }

        base.OnClosing(e);
        WpfApp.Current.Shutdown();
    }

    private void SystemEvents_SessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock
            or SessionSwitchReason.ConsoleDisconnect
            or SessionSwitchReason.RemoteDisconnect)
        {
            Dispatcher.Invoke(() =>
            {
                if (_activeGroupId is not null || DetailPage.Visibility == Visibility.Visible)
                {
                    ShowHomePage();
                }
            });
        }
    }

    private void ShowToast(string message)
    {
        ToastText.Text = message;
        ToastBanner.Visibility = Visibility.Visible;
        _toastTimer.Stop();
        _toastTimer.Start();
    }

    private static Icon CreateLockTrayIcon()
    {
        var resource = WpfApp.GetResourceStream(new Uri("pack://application:,,,/Assets/App.ico"));
        if (resource is not null)
        {
            using var stream = resource.Stream;
            return new Icon(stream);
        }

        return SystemIcons.Shield;
    }
}
