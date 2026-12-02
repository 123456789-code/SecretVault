using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using WpfApp = System.Windows.Application;
using WpfClipboard = System.Windows.Clipboard;
using WpfDataObject = System.Windows.DataObject;

namespace SecretVault.Wpf.Services;

public sealed class SecureClipboardService : IDisposable
{
    private CancellationTokenSource? _clearCts;
    private byte[]? _lastCopiedHash;

    public void CopySensitiveText(string text, int autoClearSeconds)
    {
        if (string.IsNullOrEmpty(text)) return;

        var dataObject = new WpfDataObject();
        dataObject.SetText(text);

        // 禁止进入 Windows 剪贴板历史 (Win+V) 与云剪贴板同步
        dataObject.SetData("CanIncludeInClipboardHistory", CreateDwordZeroStream());
        dataObject.SetData("CanUploadToCloudClipboard", CreateDwordZeroStream());
        dataObject.SetData("ExcludeClipboardContentFromMonitorProcessing", CreateDwordZeroStream());

        WpfClipboard.SetDataObject(dataObject, copy: true);

        byte[] copiedHash = ComputeSha256(text);
        _lastCopiedHash = copiedHash;

        _clearCts?.Cancel();
        _clearCts?.Dispose();
        _clearCts = new CancellationTokenSource();
        var token = _clearCts.Token;

        if (autoClearSeconds > 0)
        {
            _ = ClearLaterAsync(autoClearSeconds, copiedHash, token);
        }
    }

    /// <summary>
    /// 退出程序前立即检查剪贴板是否仍为本程序复制的敏感内容，若是则立即清空（遇到短暂占用时有限重试）。
    /// </summary>
    public void ClearNowIfOwned(int maxRetries = 6, int retryDelayMs = 40)
    {
        _clearCts?.Cancel();
        _clearCts?.Dispose();
        _clearCts = null;

        byte[]? expectedHash = _lastCopiedHash;
        if (expectedHash is null) return;

        var dispatcher = WpfApp.Current?.Dispatcher;
        if (dispatcher is not null && !dispatcher.HasShutdownStarted)
        {
            if (dispatcher.CheckAccess())
            {
                TryClearIfOwnedOnUiThread(expectedHash, maxRetries, retryDelayMs);
            }
            else
            {
                try
                {
                    dispatcher.Invoke(() => TryClearIfOwnedOnUiThread(expectedHash, maxRetries, retryDelayMs));
                }
                catch
                {
                    // Dispatcher shutting down.
                }
            }
        }
    }

    private async Task ClearLaterAsync(int seconds, byte[] expectedHash, CancellationToken token)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(seconds), token);

            for (int attempt = 0; attempt < 6 && !token.IsCancellationRequested; attempt++)
            {
                bool done = false;
                var dispatcher = WpfApp.Current?.Dispatcher;
                if (dispatcher is null || dispatcher.HasShutdownStarted) return;

                dispatcher.Invoke(() =>
                {
                    done = TryClearOnceOnUiThread(expectedHash);
                });

                if (done) return;
                await Task.Delay(120, token);
            }
        }
        catch (OperationCanceledException)
        {
            // Replaced by a newer copy or cleared on exit.
        }
    }

    private void TryClearIfOwnedOnUiThread(byte[] expectedHash, int maxRetries, int retryDelayMs)
    {
        for (int attempt = 0; attempt < maxRetries; attempt++)
        {
            if (TryClearOnceOnUiThread(expectedHash))
            {
                return;
            }

            if (attempt < maxRetries - 1)
            {
                Thread.Sleep(retryDelayMs);
            }
        }
    }

    /// <summary>
    /// 返回 true 表示已完成判定（已清空，或剪贴板已被用户覆盖无需再清）；返回 false 表示遇到剪贴板短暂占用需重试。
    /// </summary>
    private bool TryClearOnceOnUiThread(byte[] expectedHash)
    {
        try
        {
            if (!WpfClipboard.ContainsText())
            {
                ClearTrackedHashIfMatch(expectedHash);
                return true;
            }

            string current = WpfClipboard.GetText();
            byte[] currentHash = ComputeSha256(current);
            if (CryptographicOperations.FixedTimeEquals(currentHash, expectedHash))
            {
                WpfClipboard.Clear();
            }

            ClearTrackedHashIfMatch(expectedHash);
            return true;
        }
        catch (COMException)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    private void ClearTrackedHashIfMatch(byte[] expectedHash)
    {
        if (_lastCopiedHash is not null && ReferenceEquals(_lastCopiedHash, expectedHash))
        {
            CryptographicOperations.ZeroMemory(_lastCopiedHash);
            _lastCopiedHash = null;
        }
    }

    private static MemoryStream CreateDwordZeroStream() => new(BitConverter.GetBytes(0));

    private static byte[] ComputeSha256(string text)
        => SHA256.HashData(Encoding.UTF8.GetBytes(text));

    public void Dispose()
    {
        ClearNowIfOwned();
    }
}
