using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Resources;
using System.Windows.Threading;
using Microsoft.Win32;
using SecretVault.Core.Crypto;
using SecretVault.Core.Models;
using SecretVault.Core.Services;
using SecretVault.Core.Storage;
using SecretVault.Wpf.Dialogs;
using SecretVault.Wpf.Services;
using SecretVault.Wpf.ViewModels;
using WinForms = System.Windows.Forms;
using WpfApp = System.Windows.Application;
using WpfMessageBox = System.Windows.MessageBox;

namespace SecretVault.Wpf;

public partial class MainWindow : Window {
	private readonly AppSettings Settings;
	private readonly VaultService VaultService = new();
	private readonly SecureClipboardService ClipboardService = new();
	private readonly DispatcherTimer SessionTimer;
	private readonly DispatcherTimer ToastTimer;
	private readonly DispatcherTimer CooldownTimer;
	private readonly ObservableCollection<SecretItemRowViewModel> DetailRows = [];

	private WinForms.NotifyIcon? TrayIcon;
	private bool IsExplicitExit;

	private string? PendingAuthGroupId;
	private string? ActiveGroupId;
	private bool IsReadOnlyRecovery;
	private DateTimeOffset SessionExpiresAtUtc;
	private int ConsecutiveAuthFailures;
	private DateTimeOffset AuthCooldownUntilUtc;

	private long AuthRequestSeq;
	private bool IsAuthInFlight;
	private long DetailSessionSeq;
	private Window? ActiveSensitiveDialog;

	public MainWindow(AppSettings settings, bool start_hidden_in_tray) {
		InitializeComponent();
		Settings = settings;

		DetailItemsControl.ItemsSource = DetailRows;

		SessionTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
		SessionTimer.Tick += SessionTimer_Tick;

		ToastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3.5) };
		ToastTimer.Tick += (_, _) => {
			ToastTimer.Stop();
			ToastBanner.Visibility = Visibility.Collapsed;
		};

		CooldownTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
		CooldownTimer.Tick += CooldownTimer_Tick;

		InitializeTrayIcon();

		Deactivated += (_, _) => HideAllRevealedSecrets();
		SystemEvents.SessionSwitch += SystemEvents_SessionSwitch;

		LoadOrShowSetup();

		if (start_hidden_in_tray) {
			Hide();
		}
	}

	private void LoadOrShowSetup() {
		if (File.Exists(Settings.VaultFilePath)) {
			try {
				VaultService.LoadVault(Settings.VaultFilePath);
				ShowHomePage();
				return;
			}
			catch (Exception ex) {
				ShowSetupLoadError(ex.Message);
				return;
			}
		}

		ShowSetupCreateMode();
	}

	private void ShowSetupCreateMode() {
		SetupCreatePanel.Visibility = Visibility.Visible;
		SetupLoadErrorPanel.Visibility = Visibility.Collapsed;
		SetupTargetPathText.Text = $"将创建至：{Settings.VaultFilePath}";
		SwitchPage(SetupPage);
		SetupPasswordBox.Focus();
	}

	private void ShowSetupLoadError(string error_message) {
		SetupCreatePanel.Visibility = Visibility.Collapsed;
		SetupLoadErrorPanel.Visibility = Visibility.Visible;
		SetupLoadErrorDetail.Text = $"文件路径：{Settings.VaultFilePath}\n原因：{error_message}";

		string bak_path = $"{Settings.VaultFilePath}.bak";
		SetupLoadBackupButton.Visibility = File.Exists(bak_path) ? Visibility.Visible : Visibility.Collapsed;

		SwitchPage(SetupPage);
	}

	private void SwitchPage(UIElement target) {
		SetupPage.Visibility = (target == SetupPage) ? Visibility.Visible : Visibility.Collapsed;
		HomePage.Visibility = (target == HomePage) ? Visibility.Visible : Visibility.Collapsed;
		AuthPage.Visibility = (target == AuthPage) ? Visibility.Visible : Visibility.Collapsed;
		DetailPage.Visibility = (target == DetailPage) ? Visibility.Visible : Visibility.Collapsed;
		SettingsPage.Visibility = (target == SettingsPage) ? Visibility.Visible : Visibility.Collapsed;

		bool protect_capture = (target == DetailPage) && Settings.PreventScreenCapture;
		WindowSecurityService.SetScreenCaptureProtection(this, protect_capture);
	}

	// ==================== 首次初始化与加载失败保护 ====================

	private async void SetupCreate_Click(object sender, RoutedEventArgs e) {
		if (File.Exists(Settings.VaultFilePath)) {
			ShowSetupLoadError("目标路径已存在文件，已阻止覆盖新建以保护原数据与备份。");
			return;
		}

		string pass = SetupPasswordBox.Password;
		string confirm = SetupConfirmBox.Password;

		if (string.IsNullOrWhiteSpace(pass) || (pass.Length < 6)) {
			WpfMessageBox.Show(this, "主口令至少需要 6 位字符，建议使用便于记忆的高强度短语。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		if (!string.Equals(pass, confirm, StringComparison.Ordinal)) {
			WpfMessageBox.Show(this, "两次输入的主口令不一致。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		SetupCreateButton.IsEnabled = false;
		SetupCreateButton.Content = "正在生成主密钥并加密封装...";

		try {
			string target_path = Settings.VaultFilePath;
			await Task.Run(() => VaultService.InitializeNewVault(target_path, pass));
			SetupPasswordBox.Clear();
			SetupConfirmBox.Clear();
			Settings.Save();
			ShowHomePage();
			ShowToast("加密库已创建（Argon2id + HKDF-SHA256 + AES-256-GCM 后量子加密）");
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"初始化失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
			if (File.Exists(Settings.VaultFilePath)) {
				ShowSetupLoadError(ex.Message);
			}
		}
		finally {
			SetupCreateButton.IsEnabled = true;
			SetupCreateButton.Content = "创建加密库并进入";
		}
	}

	private void SetupOpenExisting_Click(object sender, RoutedEventArgs e) {
		var dialog = new Microsoft.Win32.OpenFileDialog {
			Title = "选择已有的 SecretVault 加密库文件",
			Filter = "JSON 文件 (*.json)|*.json|备份文件 (*.bak)|*.bak|所有文件 (*.*)|*.*"
		};

		if (dialog.ShowDialog(this) != true) return;

		try {
			VaultService.LoadVault(dialog.FileName);
			Settings.VaultFilePath = dialog.FileName;
			Settings.Save();
			ShowHomePage();
			ShowToast("已加载本地加密库");
		}
		catch (InvalidVaultFormatException ex) {
			WpfMessageBox.Show(this, ex.Message, "格式不匹配", MessageBoxButton.OK, MessageBoxImage.Warning);
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"无法读取该文件：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void SetupLoadBackup_Click(object sender, RoutedEventArgs e) {
		string bak_path = $"{Settings.VaultFilePath}.bak";
		if (!File.Exists(bak_path)) {
			WpfMessageBox.Show(this, "未找到对应的 .bak 备份文件。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		try {
			VaultService.LoadVault(bak_path);
			Settings.VaultFilePath = bak_path;
			Settings.Save();
			ShowHomePage();
			ShowToast("已加载 .bak 备份文件（原损坏文件已原样保留）");
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"备份文件同样无法加载：{ex.Message}", "加载失败", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void SetupCreateAtNewPath_Click(object sender, RoutedEventArgs e) {
		var dialog = new Microsoft.Win32.SaveFileDialog {
			Title = "选择新位置创建空白加密库",
			InitialDirectory = Directory.Exists(AppSettings.AppDataFolder) ? AppSettings.AppDataFolder : AppContext.BaseDirectory,
			FileName = $"vault_{DateTime.Now:yyyyMMdd_HHmm}.json",
			Filter = "JSON 文件 (*.json)|*.json",
			OverwritePrompt = false
		};

		if (dialog.ShowDialog(this) != true) return;

		if (File.Exists(dialog.FileName)) {
			WpfMessageBox.Show(this, "所选路径已存在文件，请指定一个全新的文件名。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		Settings.VaultFilePath = dialog.FileName;
		ShowSetupCreateMode();
	}

	// ==================== 主页面 (一级词条) ====================

	private void ShowHomePage() {
		InvalidateActiveSession();
		RefreshGroupList();
		SwitchPage(HomePage);
	}

	private void RefreshGroupList() {
		string query = GroupSearchBox.Text?.Trim() ?? string.Empty;
		List<GroupCardViewModel> filtered = VaultService.Groups
			.Where(group => string.IsNullOrEmpty(query) || group.Title.Contains(query, StringComparison.OrdinalIgnoreCase))
			.OrderBy(group => group.Title, StringComparer.CurrentCultureIgnoreCase)
			.Select(group => new GroupCardViewModel {
				Id = group.Id,
				Title = group.Title,
				ItemCount = group.Items.Count,
				UpdatedAtLocal = group.UpdatedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
			})
			.ToList();

		GroupsItemsControl.ItemsSource = filtered;
		EmptyGroupsHint.Visibility = (filtered.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
	}

	private void GroupSearchBox_TextChanged(object sender, TextChangedEventArgs e) {
		RefreshGroupList();
	}

	private void AddGroup_Click(object sender, RoutedEventArgs e) {
		var dialog = new TextPromptDialog("新建一级词条", "请输入一级词条名称（如 Google、Github、Steam）：") {
			Owner = this
		};

		if (dialog.ShowDialog() == true) {
			try {
				VaultService.AddGroup(dialog.ResultText);
				RefreshGroupList();
				ShowToast($"已新建词条「{dialog.ResultText}」");
			}
			catch (Exception ex) {
				WpfMessageBox.Show(this, $"保存失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
			}
		}
	}

	private void RenameGroup_Click(object sender, RoutedEventArgs e) {
		e.Handled = true;
		if (sender is not System.Windows.Controls.Button { Tag: string group_id }) return;
		VaultGroup? group = VaultService.Groups.FirstOrDefault(item => item.Id == group_id);
		if (group is null) return;

		var dialog = new TextPromptDialog("重命名一级词条", "请输入新的词条名称：", group.Title) {
			Owner = this
		};

		if (dialog.ShowDialog() == true) {
			try {
				VaultService.RenameGroup(group_id, dialog.ResultText);
				RefreshGroupList();
				ShowToast("已重命名");
			}
			catch (Exception ex) {
				WpfMessageBox.Show(this, $"重命名失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
			}
		}
	}

	private void DeleteGroup_Click(object sender, RoutedEventArgs e) {
		e.Handled = true;
		if (sender is not System.Windows.Controls.Button { Tag: string group_id }) return;
		VaultGroup? group = VaultService.Groups.FirstOrDefault(item => item.Id == group_id);
		if (group is null) return;

		MessageBoxResult confirm = WpfMessageBox.Show(
			this,
			$"确定要删除一级词条「{group.Title}」及其内部全部 {group.Items.Count} 条加密记录吗？此操作不可撤销。",
			"确认删除",
			MessageBoxButton.YesNo,
			MessageBoxImage.Warning);

		if (confirm == MessageBoxResult.Yes) {
			try {
				VaultService.DeleteGroup(group_id);
				RefreshGroupList();
				ShowToast($"已删除「{group.Title}」");
			}
			catch (Exception ex) {
				WpfMessageBox.Show(this, $"删除失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
			}
		}
	}

	private void GroupCard_Click(object sender, MouseButtonEventArgs e) {
		if (sender is FrameworkElement { DataContext: GroupCardViewModel card }) {
			OpenAuthPage(card.Id, expired_notice: false);
		}
	}

	// ==================== 鉴权拦截页 ====================

	private void OpenAuthPage(string group_id, bool expired_notice) {
		InvalidateActiveSession();

		VaultGroup? group = VaultService.Groups.FirstOrDefault(item => item.Id == group_id);
		if (group is null) {
			ShowHomePage();
			return;
		}

		PendingAuthGroupId = group_id;
		AuthTitleText.Text = $"解锁「{group.Title}」";
		AuthSubtitleText.Text = expired_notice
			? "已超过 5 分钟绝对安全时限，界面已自动锁定。请重新输入主口令继续查看。"
			: "请输入仅记录在您大脑中的主口令。解锁后绝对 5 分钟失效，退回主页面即刻锁定。";
		AuthErrorText.Visibility = Visibility.Collapsed;
		AuthPasswordBox.Clear();

		if (IsInAuthCooldown()) {
			UpdateCooldownUi();
		}
		else {
			AuthUnlockButton.IsEnabled = true;
			AuthUnlockButton.Content = "验证并解锁";
		}

		SwitchPage(AuthPage);
		AuthPasswordBox.Focus();
	}

	private void AuthPasswordBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e) {
		if (e.Key == Key.Enter) {
			e.Handled = true;
			_ = TryStartAuthUnlockAsync();
		}
		else if (e.Key == Key.Escape) {
			e.Handled = true;
			AuthCancel_Click(sender, e);
		}
	}

	private void AuthCancel_Click(object sender, RoutedEventArgs e) {
		ShowHomePage();
	}

	private async void AuthUnlock_Click(object sender, RoutedEventArgs e) {
		await TryStartAuthUnlockAsync();
	}

	private async Task TryStartAuthUnlockAsync() {
		if ((AuthPage.Visibility != Visibility.Visible) || (PendingAuthGroupId is null)) return;
		if (IsAuthInFlight) return;
		if (IsInAuthCooldown()) {
			UpdateCooldownUi();
			return;
		}

		string pass = AuthPasswordBox.Password;
		if (string.IsNullOrEmpty(pass)) {
			ShowAuthError("请输入主口令。");
			return;
		}

		string target_group_id = PendingAuthGroupId;
		AuthRequestSeq++;
		long request_id = AuthRequestSeq;
		IsAuthInFlight = true;

		AuthUnlockButton.IsEnabled = false;
		AuthUnlockButton.Content = "验证中...";
		AuthErrorText.Visibility = Visibility.Collapsed;

		try {
			GroupUnlockResult unlock_result = await Task.Run(() => VaultService.UnlockGroupWithRecovery(target_group_id, pass));

			if ((request_id != AuthRequestSeq)
				|| (AuthPage.Visibility != Visibility.Visible)
				|| !string.Equals(PendingAuthGroupId, target_group_id, StringComparison.Ordinal)) {
				return;
			}

			ConsecutiveAuthFailures = 0;
			AuthCooldownUntilUtc = DateTimeOffset.MinValue;
			CooldownTimer.Stop();
			AuthPasswordBox.Clear();
			EnterDetailPage(target_group_id, unlock_result);
		}
		catch (InvalidMasterPasswordException) {
			if ((request_id != AuthRequestSeq) || (AuthPage.Visibility != Visibility.Visible)) {
				return;
			}

			ConsecutiveAuthFailures++;
			int cooldown_seconds = ConsecutiveAuthFailures switch {
				<= 2 => 0,
				3 => 3,
				4 => 8,
				5 => 15,
				_ => 30
			};

			if (cooldown_seconds > 0) {
				AuthCooldownUntilUtc = DateTimeOffset.UtcNow.AddSeconds(cooldown_seconds);
				CooldownTimer.Start();
				ShowAuthError($"主口令连续错误 {ConsecutiveAuthFailures} 次，请等待 {cooldown_seconds} 秒后重试。");
			}
			else {
				ShowAuthError("主口令错误，请重试。");
			}

			AuthPasswordBox.SelectAll();
			AuthPasswordBox.Focus();
		}
		catch (Exception ex) {
			if ((request_id != AuthRequestSeq) || (AuthPage.Visibility != Visibility.Visible)) {
				return;
			}

			ShowAuthError($"解密失败：{ex.Message}");
		}
		finally {
			if (request_id == AuthRequestSeq) {
				IsAuthInFlight = false;
				if (AuthPage.Visibility == Visibility.Visible) {
					if (IsInAuthCooldown()) {
						UpdateCooldownUi();
					}
					else {
						AuthUnlockButton.IsEnabled = true;
						AuthUnlockButton.Content = "验证并解锁";
					}
				}
			}
		}
	}

	private bool IsInAuthCooldown() {
		return DateTimeOffset.UtcNow < AuthCooldownUntilUtc;
	}

	private void CooldownTimer_Tick(object? sender, EventArgs e) {
		UpdateCooldownUi();
	}

	private void UpdateCooldownUi() {
		if (IsAuthInFlight) return;

		TimeSpan left = AuthCooldownUntilUtc - DateTimeOffset.UtcNow;
		if (left <= TimeSpan.Zero) {
			CooldownTimer.Stop();
			AuthUnlockButton.IsEnabled = true;
			AuthUnlockButton.Content = "验证并解锁";
			return;
		}

		int sec = (int)Math.Ceiling(left.TotalSeconds);
		AuthUnlockButton.IsEnabled = false;
		AuthUnlockButton.Content = $"冷却中 ({sec}s)...";
	}

	private void ShowAuthError(string message) {
		AuthErrorText.Text = message;
		AuthErrorText.Visibility = Visibility.Visible;
	}

	// ==================== 详情页 (绝对 5 分钟倒计时 + 按住查看 + 只读恢复) ====================

	private void EnterDetailPage(string group_id, GroupUnlockResult unlock_result) {
		VaultGroup? group = VaultService.Groups.FirstOrDefault(item => item.Id == group_id);
		if (group is null) {
			ShowHomePage();
			return;
		}

		DetailSessionSeq++;
		ActiveGroupId = group_id;
		PendingAuthGroupId = null;
		IsReadOnlyRecovery = unlock_result.HasCorruptedItems;

		DetailGroupTitleText.Text = IsReadOnlyRecovery
			? $"{group.Title}（只读恢复模式）"
			: group.Title;

		AddSecretItemButton.IsEnabled = !IsReadOnlyRecovery;

		if (IsReadOnlyRecovery) {
			string broken_ids = string.Join("、", unlock_result.CorruptedItems.Select(info => info.ItemId[..Math.Min(8, info.ItemId.Length)]));
			RecoveryBannerText.Text =
				$"检测到 {unlock_result.CorruptedItems.Count} 条记录校验失败或已损坏（ID 前缀：{broken_ids}）。当前以只读恢复模式展示其余 {unlock_result.Items.Count} 条完好记录，原库文件保持完整未作任何修改。";
			RecoveryBanner.Visibility = Visibility.Visible;
		}
		else {
			RecoveryBanner.Visibility = Visibility.Collapsed;
		}

		DetailRows.Clear();
		bool can_edit = !IsReadOnlyRecovery;
		foreach (DecryptedSecretItem item in unlock_result.Items) {
			DetailRows.Add(new SecretItemRowViewModel(item, can_edit));
		}

		EmptyDetailHint.Visibility = (DetailRows.Count == 0) ? Visibility.Visible : Visibility.Collapsed;

		SessionExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(Settings.SessionTimeoutSeconds);
		UpdateCountdownDisplay();
		SessionTimer.Start();

		SwitchPage(DetailPage);
	}

	private void SessionTimer_Tick(object? sender, EventArgs e) {
		if (ActiveGroupId is null) {
			SessionTimer.Stop();
			return;
		}

		TimeSpan remaining = SessionExpiresAtUtc - DateTimeOffset.UtcNow;
		if (remaining <= TimeSpan.Zero) {
			string expired_group_id = ActiveGroupId;
			InvalidateActiveSession();
			OpenAuthPage(expired_group_id, expired_notice: true);
			return;
		}

		UpdateCountdownDisplay();
	}

	private void UpdateCountdownDisplay() {
		TimeSpan remaining = SessionExpiresAtUtc - DateTimeOffset.UtcNow;
		if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;

		CountdownText.Text = $"⏱ {(int)remaining.TotalMinutes:00}:{remaining.Seconds:00}";

		if (remaining.TotalSeconds <= 30) {
			CountdownBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(120, 53, 15));
			CountdownBadge.BorderBrush = (System.Windows.Media.Brush)FindResource("WarningBrush");
			CountdownText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(254, 243, 199));
		}
		else {
			CountdownBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(19, 78, 74));
			CountdownBadge.BorderBrush = (System.Windows.Media.Brush)FindResource("AccentBrush");
			CountdownText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(167, 243, 208));
		}
	}

	private void DetailBack_Click(object sender, RoutedEventArgs e) {
		ShowHomePage();
	}

	private void InvalidateActiveSession() {
		AuthRequestSeq++;
		IsAuthInFlight = false;
		DetailSessionSeq++;

		SessionTimer.Stop();
		CloseActiveSensitiveDialog();
		HideAllRevealedSecrets();

		DetailRows.Clear();
		ActiveGroupId = null;
		PendingAuthGroupId = null;
		IsReadOnlyRecovery = false;

		VaultService.LockSession();
		AuthPasswordBox.Clear();
		RecoveryBanner.Visibility = Visibility.Collapsed;
	}

	private void CloseActiveSensitiveDialog() {
		Window? dialog = ActiveSensitiveDialog;
		if (dialog is null) return;

		ActiveSensitiveDialog = null;
		try {
			if (dialog is ItemEditorDialog editor) {
				editor.ForceSecureClose();
			}
			else if (dialog is ConfirmDialog confirm) {
				confirm.ForceClose();
			}
			else {
				dialog.Close();
			}
		}
		catch {
		}
	}

	private bool IsDetailSessionValid(string expected_group_id, long expected_session_seq) {
		return (DetailPage.Visibility == Visibility.Visible)
			&& !IsReadOnlyRecovery
			&& (DetailSessionSeq == expected_session_seq)
			&& string.Equals(ActiveGroupId, expected_group_id, StringComparison.Ordinal)
			&& (DateTimeOffset.UtcNow < SessionExpiresAtUtc);
	}

	private void HideAllRevealedSecrets() {
		foreach (SecretItemRowViewModel row in DetailRows) {
			row.IsRevealed = false;
		}
	}

	private void SecretRevealArea_MouseDown(object sender, MouseButtonEventArgs e) {
		if (sender is FrameworkElement { Tag: SecretItemRowViewModel row } element) {
			row.IsRevealed = true;
			element.CaptureMouse();
			e.Handled = true;
		}
	}

	private void SecretRevealArea_MouseUp(object sender, MouseButtonEventArgs e) {
		if (sender is FrameworkElement { Tag: SecretItemRowViewModel row } element) {
			row.IsRevealed = false;
			if (element.IsMouseCaptured) {
				element.ReleaseMouseCapture();
			}
			e.Handled = true;
		}
	}

	private void SecretRevealArea_LostCapture(object sender, System.Windows.Input.MouseEventArgs e) {
		if (sender is FrameworkElement { Tag: SecretItemRowViewModel row }) {
			row.IsRevealed = false;
		}
	}

	private void AddSecretItem_Click(object sender, RoutedEventArgs e) {
		if ((ActiveGroupId is null) || IsReadOnlyRecovery) return;
		string group_id = ActiveGroupId;
		long session_seq = DetailSessionSeq;

		var dialog = new ItemEditorDialog { Owner = this };
		ActiveSensitiveDialog = dialog;
		bool? result;
		try {
			result = dialog.ShowDialog();
		}
		finally {
			if (ReferenceEquals(ActiveSensitiveDialog, dialog)) {
				ActiveSensitiveDialog = null;
			}
		}

		if ((result != true) || (dialog.ResultPayload is null)) return;
		if (!IsDetailSessionValid(group_id, session_seq)) {
			ShowToast("会话已过期或已锁定，本次新增未写入，请重新验证。");
			return;
		}

		try {
			EncryptedSecretItem encrypted = VaultService.AddItem(group_id, dialog.ResultPayload);
			DetailRows.Add(new SecretItemRowViewModel(new DecryptedSecretItem {
				Id = encrypted.Id,
				UpdatedAt = encrypted.UpdatedAt,
				Payload = dialog.ResultPayload
			}));
			EmptyDetailHint.Visibility = Visibility.Collapsed;
			ShowToast("已使用 AES-256-GCM 加密保存新词条");
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"保存失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void EditSecretItem_Click(object sender, RoutedEventArgs e) {
		if ((ActiveGroupId is null) || IsReadOnlyRecovery) return;
		if (sender is not System.Windows.Controls.Button { Tag: SecretItemRowViewModel row }) return;

		string group_id = ActiveGroupId;
		long session_seq = DetailSessionSeq;
		string item_id = row.Id;

		var dialog = new ItemEditorDialog(row.Item.Payload) { Owner = this };
		ActiveSensitiveDialog = dialog;
		bool? result;
		try {
			result = dialog.ShowDialog();
		}
		finally {
			if (ReferenceEquals(ActiveSensitiveDialog, dialog)) {
				ActiveSensitiveDialog = null;
			}
		}

		if ((result != true) || (dialog.ResultPayload is null)) return;
		if (!IsDetailSessionValid(group_id, session_seq)) {
			ShowToast("会话已过期或已锁定，本次修改未写入，请重新验证。");
			return;
		}

		try {
			VaultService.UpdateItem(group_id, item_id, dialog.ResultPayload);
			int idx = DetailRows.IndexOf(row);
			if (idx >= 0) {
				DetailRows[idx] = new SecretItemRowViewModel(new DecryptedSecretItem {
					Id = item_id,
					UpdatedAt = DateTimeOffset.UtcNow,
					Payload = dialog.ResultPayload
				});
			}
			ShowToast("已重新生成随机 Salt/Nonce 并加密更新");
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"更新失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void DeleteSecretItem_Click(object sender, RoutedEventArgs e) {
		if ((ActiveGroupId is null) || IsReadOnlyRecovery) return;
		if (sender is not System.Windows.Controls.Button { Tag: SecretItemRowViewModel row }) return;

		string group_id = ActiveGroupId;
		long session_seq = DetailSessionSeq;
		string item_id = row.Id;

		var dialog = new ConfirmDialog("确认删除", $"确定删除二级词条「{row.Label}」吗？此操作不可撤销。") {
			Owner = this
		};
		ActiveSensitiveDialog = dialog;
		bool? confirmed;
		try {
			confirmed = dialog.ShowDialog();
		}
		finally {
			if (ReferenceEquals(ActiveSensitiveDialog, dialog)) {
				ActiveSensitiveDialog = null;
			}
		}

		if (confirmed != true) return;
		if (!IsDetailSessionValid(group_id, session_seq)) {
			ShowToast("会话已过期或已锁定，本次删除已中止，请重新验证。");
			return;
		}

		try {
			VaultService.DeleteItem(group_id, item_id);
			DetailRows.Remove(row);
			EmptyDetailHint.Visibility = (DetailRows.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
			ShowToast("已删除二级词条");
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"删除失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void CopySecretItem_Click(object sender, RoutedEventArgs e) {
		if (sender is not System.Windows.Controls.Button { Tag: SecretItemRowViewModel row } btn) return;
		SecretPayload payload = row.Item.Payload;

		if (payload.Kind == SecretItemKind.Single) {
			CopySensitiveWithToast(payload.FormatForCopy(), row.Label);
			return;
		}

		var menu = new System.Windows.Controls.ContextMenu();

		var copy_all = new System.Windows.Controls.MenuItem { Header = "复制全部内容" };
		copy_all.Click += (_, _) => CopySensitiveWithToast(payload.FormatForCopy(), row.Label);
		menu.Items.Add(copy_all);
		menu.Items.Add(new Separator());

		if ((payload.Kind == SecretItemKind.CodeList) && (payload.Values is not null)) {
			for (int i = 0; i < payload.Values.Count; i++) {
				int index = i;
				string val = payload.Values[i];
				var item = new System.Windows.Controls.MenuItem { Header = $"仅复制第 {index + 1} 条恢复码" };
				item.Click += (_, _) => CopySensitiveWithToast(val, $"{row.Label} #{index + 1}");
				menu.Items.Add(item);
			}
		}
		else if ((payload.Kind == SecretItemKind.KeyValue) && (payload.Fields is not null)) {
			foreach (SecretFieldPair field in payload.Fields) {
				SecretFieldPair captured = field;
				var item = new System.Windows.Controls.MenuItem { Header = $"仅复制字段：{captured.Key}" };
				item.Click += (_, _) => CopySensitiveWithToast(captured.Value, captured.Key);
				menu.Items.Add(item);
			}
		}

		menu.PlacementTarget = btn;
		menu.IsOpen = true;
	}

	private void CopySensitiveWithToast(string text, string label) {
		ClipboardService.CopySensitiveText(text, Settings.ClipboardAutoClearSeconds);
		ShowToast($"已安全复制「{label}」（屏蔽 Win+V 历史，{Settings.ClipboardAutoClearSeconds} 秒后自动清空）");
	}

	// ==================== 设置页面 ====================

	private void OpenSettings_Click(object sender, RoutedEventArgs e) {
		InvalidateActiveSession();

		RefreshStartupStatusUi();
		TrayCheckBox.IsChecked = Settings.MinimizeToTrayOnClose;
		ScreenCaptureCheckBox.IsChecked = Settings.PreventScreenCapture;
		VaultPathText.Text = $"当前加密库路径：{Settings.VaultFilePath}（v{VaultService.VaultVersion} 后量子对称加密）";

		OldPassBox.Clear();
		NewPassBox.Clear();
		ConfirmNewPassBox.Clear();

		SwitchPage(SettingsPage);
	}

	private void RefreshStartupStatusUi() {
		bool enabled_here = StartupService.IsEnabledForCurrentExe();
		string? registered_path = StartupService.GetRegisteredExecutablePath();

		StartupCheckBox.IsChecked = enabled_here;
		if (enabled_here) {
			StartupStatusText.Text = $"已绑定当前程序：{registered_path}";
		}
		else if (!string.IsNullOrWhiteSpace(registered_path)) {
			StartupStatusText.Text = $"当前自启指向另一路径（勾选可切换为当前程序）：{registered_path}";
		}
		else {
			StartupStatusText.Text = "当前未启用开机自启。";
		}
	}

	private void SettingsBack_Click(object sender, RoutedEventArgs e) {
		ShowHomePage();
	}

	private void StartupCheckBox_Click(object sender, RoutedEventArgs e) {
		bool enable = StartupCheckBox.IsChecked == true;
		try {
			StartupService.SetEnabled(enable);
			Settings.LaunchOnStartup = enable;
			Settings.Save();
			RefreshStartupStatusUi();
			ShowToast(enable ? "已将开机自启绑定到当前程序" : "已关闭当前程序的开机自启");
		}
		catch (Exception ex) {
			RefreshStartupStatusUi();
			WpfMessageBox.Show(this, $"设置开机自启失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void TrayCheckBox_Click(object sender, RoutedEventArgs e) {
		Settings.MinimizeToTrayOnClose = TrayCheckBox.IsChecked == true;
		Settings.Save();
		ShowToast(Settings.MinimizeToTrayOnClose ? "关闭窗口时将自动锁定并驻留托盘" : "关闭窗口时将直接退出程序");
	}

	private void ScreenCaptureCheckBox_Click(object sender, RoutedEventArgs e) {
		Settings.PreventScreenCapture = ScreenCaptureCheckBox.IsChecked == true;
		Settings.Save();
		ShowToast(Settings.PreventScreenCapture ? "已开启详情页防截屏保护" : "已关闭详情页防截屏保护");
	}

	private async void ImportLegacyJson_Click(object sender, RoutedEventArgs e) {
		var dialog = new Microsoft.Win32.OpenFileDialog {
			Title = "选择旧版明文 JSON 文件进行加密导入",
			Filter = "JSON 文件 (*.json)|*.json|所有文件 (*.*)|*.*"
		};

		if (dialog.ShowDialog(this) != true) return;

		var pass_dialog = new PasswordPromptDialog("验证主口令以加密导入", "请输入大脑主口令，系统将使用 v2 后量子对称加密导入词条：") {
			Owner = this
		};
		if (pass_dialog.ShowDialog() != true) return;

		string passphrase = pass_dialog.ResultPassword;
		string source_file = dialog.FileName;

		try {
			LegacyImportResult result = await Task.Run(() => VaultService.ImportLegacyJson(source_file, passphrase));
			WpfMessageBox.Show(
				this,
				$"导入完成！\n\n新增一级词条：{result.GroupsAdded} 个\n合并已有词条：{result.GroupsMerged} 个\n已加密写入二级记录：{result.ItemsImported} 条\n\n提示：原明文 JSON 文件未被修改，确认无误后请手动安全删除原明文文件。",
				"导入成功",
				MessageBoxButton.OK,
				MessageBoxImage.Information);
		}
		catch (InvalidMasterPasswordException) {
			WpfMessageBox.Show(this, "主口令错误，导入已取消。", "验证失败", MessageBoxButton.OK, MessageBoxImage.Error);
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"导入失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void ExportRecoveryKit_Click(object sender, RoutedEventArgs e) {
		var dialog = new Microsoft.Win32.SaveFileDialog {
			Title = "导出完整自解义冷备包（含原生最小解密器与当前密文库）",
			FileName = $"SecretVault_RecoveryKit_{DateTime.Now:yyyyMMdd_HHmm}.zip",
			Filter = "ZIP 压缩包 (*.zip)|*.zip"
		};

		if (dialog.ShowDialog(this) != true) return;

		try {
			RecoveryKitExportResult result = RecoveryKitExporter.ExportZip(VaultService, dialog.FileName);
			double size_kb = result.ZipSizeBytes / 1024.0;
			WpfMessageBox.Show(
				this,
				$"已成功导出完整自解义包（{size_kb:F1} KB）：\n{result.ZipFilePath}\n\n压缩包内包含：\n• immutable/SecretVault.Recovery.exe（零依赖原生 C++ 解密器）\n• immutable/recover.py（跨平台 Python 兜底脚本）\n• immutable/SPEC_v2.md（v2 加密算法白皮书）\n• immutable/SHA256SUMS.txt（校验清单）\n• live/vault.json（当前实时密文库快照）\n\n可直接异地冷备，无需安装主程序即可凭借主口令独立还原全部明文。",
				"导出成功",
				MessageBoxButton.OK,
				MessageBoxImage.Information);
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"导出完整自解义包失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
	}

	private void ExportBackup_Click(object sender, RoutedEventArgs e) {
		var dialog = new Microsoft.Win32.SaveFileDialog {
			Title = "导出加密库备份",
			FileName = $"SecretVault_Backup_{DateTime.Now:yyyyMMdd_HHmm}.json",
			Filter = "JSON 文件 (*.json)|*.json"
		};

		if (dialog.ShowDialog(this) == true) {
			try {
				VaultService.ExportVaultCopy(dialog.FileName);
				ShowToast("已导出加密库备份");
			}
			catch (Exception ex) {
				WpfMessageBox.Show(this, $"导出失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
			}
		}
	}

	private void OpenVaultFolder_Click(object sender, RoutedEventArgs e) {
		string? dir = Path.GetDirectoryName(Settings.VaultFilePath);
		if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) {
			dir = AppSettings.AppDataFolder;
			Directory.CreateDirectory(dir);
		}
		Process.Start(new ProcessStartInfo("explorer.exe", dir) { UseShellExecute = true });
	}

	private async void ChangePassword_Click(object sender, RoutedEventArgs e) {
		string old_pass = OldPassBox.Password;
		string new_pass = NewPassBox.Password;
		string confirm = ConfirmNewPassBox.Password;

		if (string.IsNullOrEmpty(old_pass) || string.IsNullOrWhiteSpace(new_pass) || (new_pass.Length < 6)) {
			WpfMessageBox.Show(this, "请填写当前主口令，并确保新主口令不少于 6 位。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		if (!string.Equals(new_pass, confirm, StringComparison.Ordinal)) {
			WpfMessageBox.Show(this, "两次输入的新主口令不一致。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		ChangePassButton.IsEnabled = false;
		ChangePassButton.Content = "重新封装主密钥中...";

		try {
			await Task.Run(() => VaultService.ChangeMasterPassphrase(old_pass, new_pass));
			OldPassBox.Clear();
			NewPassBox.Clear();
			ConfirmNewPassBox.Clear();
			ShowToast("主口令已更新（主密钥已重新封装）");
		}
		catch (InvalidMasterPasswordException) {
			WpfMessageBox.Show(this, "当前主口令错误。", "验证失败", MessageBoxButton.OK, MessageBoxImage.Error);
		}
		catch (Exception ex) {
			WpfMessageBox.Show(this, $"修改失败：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
		}
		finally {
			ChangePassButton.IsEnabled = true;
			ChangePassButton.Content = "更新主口令";
		}
	}

	// ==================== 系统托盘与生命周期安全 ====================

	private void InitializeTrayIcon() {
		var menu = new WinForms.ContextMenuStrip();
		menu.Items.Add("打开主界面", null, (_, _) => RestoreFromTray());
		menu.Items.Add(new WinForms.ToolStripSeparator());
		menu.Items.Add("彻底退出", null, (_, _) => ExitApplication());

		TrayIcon = new WinForms.NotifyIcon {
			Icon = CreateLockTrayIcon(),
			Text = "SecretVault",
			Visible = true,
			ContextMenuStrip = menu
		};
		TrayIcon.DoubleClick += (_, _) => RestoreFromTray();
	}

	private void RestoreFromTray() {
		Dispatcher.Invoke(() => {
			Show();
			WindowState = WindowState.Normal;
			Activate();
		});
	}

	private void ExitApplication() {
		IsExplicitExit = true;
		InvalidateActiveSession();
		Close();
		WpfApp.Current.Shutdown();
	}

	private bool NeedsLockOnHideOrSystemEvent() {
		return (ActiveGroupId is not null)
			|| (PendingAuthGroupId is not null)
			|| IsAuthInFlight
			|| (ActiveSensitiveDialog is not null)
			|| (DetailPage.Visibility == Visibility.Visible)
			|| (AuthPage.Visibility == Visibility.Visible);
	}

	protected override void OnClosing(CancelEventArgs e) {
		if (NeedsLockOnHideOrSystemEvent()) {
			if (VaultService.IsLoaded) {
				ShowHomePage();
			}
			else {
				InvalidateActiveSession();
			}
		}

		if (!IsExplicitExit && Settings.MinimizeToTrayOnClose) {
			e.Cancel = true;
			Hide();
			return;
		}

		SystemEvents.SessionSwitch -= SystemEvents_SessionSwitch;
		VaultService.Dispose();
		ClipboardService.Dispose();

		if (TrayIcon is not null) {
			TrayIcon.Visible = false;
			TrayIcon.Dispose();
			TrayIcon = null;
		}

		base.OnClosing(e);
		WpfApp.Current.Shutdown();
	}

	private void SystemEvents_SessionSwitch(object sender, SessionSwitchEventArgs e) {
		if (e.Reason is SessionSwitchReason.SessionLock
			or SessionSwitchReason.ConsoleDisconnect
			or SessionSwitchReason.RemoteDisconnect) {
			Dispatcher.Invoke(() => {
				if (NeedsLockOnHideOrSystemEvent()) {
					if (VaultService.IsLoaded) {
						ShowHomePage();
					}
					else {
						InvalidateActiveSession();
					}
				}
			});
		}
	}

	private void ShowToast(string message) {
		ToastText.Text = message;
		ToastBanner.Visibility = Visibility.Visible;
		ToastTimer.Stop();
		ToastTimer.Start();
	}

	private static Icon CreateLockTrayIcon() {
		StreamResourceInfo? resource = WpfApp.GetResourceStream(new Uri("pack://application:,,,/Assets/App.ico"));
		if (resource is not null) {
			using Stream stream = resource.Stream;
			return new Icon(stream);
		}

		return SystemIcons.Shield;
	}
}
