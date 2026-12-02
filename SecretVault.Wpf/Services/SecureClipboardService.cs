using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Threading;
using WpfApp = System.Windows.Application;
using WpfClipboard = System.Windows.Clipboard;
using WpfDataObject = System.Windows.DataObject;

namespace SecretVault.Wpf.Services;

public sealed class SecureClipboardService : IDisposable {
	private CancellationTokenSource? ClearCts;
	private byte[]? LastCopiedHash;

	public void CopySensitiveText(string text, int auto_clear_seconds) {
		if (string.IsNullOrEmpty(text)) return;

		var data_object = new WpfDataObject();
		data_object.SetText(text);

		data_object.SetData("CanIncludeInClipboardHistory", CreateDwordZeroStream());
		data_object.SetData("CanUploadToCloudClipboard", CreateDwordZeroStream());
		data_object.SetData("ExcludeClipboardContentFromMonitorProcessing", CreateDwordZeroStream());

		WpfClipboard.SetDataObject(data_object, copy: true);

		byte[] copied_hash = ComputeSha256(text);
		LastCopiedHash = copied_hash;

		ClearCts?.Cancel();
		ClearCts?.Dispose();
		ClearCts = new CancellationTokenSource();
		CancellationToken token = ClearCts.Token;

		if (auto_clear_seconds > 0) {
			_ = ClearLaterAsync(auto_clear_seconds, copied_hash, token);
		}
	}

	/// <summary>
	/// 退出程序前立即检查剪贴板是否仍为本程序复制的敏感内容，若是则立即清空（遇到短暂占用时有限重试）。
	/// </summary>
	public void ClearNowIfOwned(int max_retries = 6, int retry_delay_ms = 40) {
		ClearCts?.Cancel();
		ClearCts?.Dispose();
		ClearCts = null;

		byte[]? expected_hash = LastCopiedHash;
		if (expected_hash is null) return;

		Dispatcher? dispatcher = WpfApp.Current?.Dispatcher;
		if ((dispatcher is not null) && !dispatcher.HasShutdownStarted) {
			if (dispatcher.CheckAccess()) {
				TryClearIfOwnedOnUiThread(expected_hash, max_retries, retry_delay_ms);
			}
			else {
				try {
					dispatcher.Invoke(() => TryClearIfOwnedOnUiThread(expected_hash, max_retries, retry_delay_ms));
				}
				catch {
				}
			}
		}
	}

	private async Task ClearLaterAsync(int seconds, byte[] expected_hash, CancellationToken token) {
		try {
			await Task.Delay(TimeSpan.FromSeconds(seconds), token);

			for (int attempt = 0; (attempt < 6) && !token.IsCancellationRequested; attempt++) {
				bool done = false;
				Dispatcher? dispatcher = WpfApp.Current?.Dispatcher;
				if ((dispatcher is null) || dispatcher.HasShutdownStarted) return;

				dispatcher.Invoke(() => {
					done = TryClearOnceOnUiThread(expected_hash);
				});

				if (done) return;
				await Task.Delay(120, token);
			}
		}
		catch (OperationCanceledException) {
		}
	}

	private void TryClearIfOwnedOnUiThread(byte[] expected_hash, int max_retries, int retry_delay_ms) {
		for (int attempt = 0; attempt < max_retries; attempt++) {
			if (TryClearOnceOnUiThread(expected_hash)) {
				return;
			}

			if (attempt < (max_retries - 1)) {
				Thread.Sleep(retry_delay_ms);
			}
		}
	}

	private bool TryClearOnceOnUiThread(byte[] expected_hash) {
		try {
			if (!WpfClipboard.ContainsText()) {
				ClearTrackedHashIfMatch(expected_hash);
				return true;
			}

			string current = WpfClipboard.GetText();
			byte[] current_hash = ComputeSha256(current);
			if (CryptographicOperations.FixedTimeEquals(current_hash, expected_hash)) {
				WpfClipboard.Clear();
			}

			ClearTrackedHashIfMatch(expected_hash);
			return true;
		}
		catch (COMException) {
			return false;
		}
		catch {
			return false;
		}
	}

	private void ClearTrackedHashIfMatch(byte[] expected_hash) {
		if ((LastCopiedHash is not null) && ReferenceEquals(LastCopiedHash, expected_hash)) {
			CryptographicOperations.ZeroMemory(LastCopiedHash);
			LastCopiedHash = null;
		}
	}

	private static MemoryStream CreateDwordZeroStream() {
		return new MemoryStream(BitConverter.GetBytes(0));
	}

	private static byte[] ComputeSha256(string text) {
		return SHA256.HashData(Encoding.UTF8.GetBytes(text));
	}

	public void Dispose() {
		ClearNowIfOwned();
	}
}
