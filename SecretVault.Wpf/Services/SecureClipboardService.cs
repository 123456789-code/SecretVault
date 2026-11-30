using System.IO;
using System.Security.Cryptography;
using System.Text;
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

        _lastCopiedHash = ComputeSha256(text);

        _clearCts?.Cancel();
        _clearCts?.Dispose();
        _clearCts = new CancellationTokenSource();
        var token = _clearCts.Token;

        if (autoClearSeconds > 0)
        {
            _ = ClearLaterAsync(autoClearSeconds, _lastCopiedHash, token);
        }
    }

    private static async Task ClearLaterAsync(int seconds, byte[] expectedHash, CancellationToken token)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(seconds), token);
            WpfApp.Current?.Dispatcher.Invoke(() =>
            {
                try
                {
                    if (WpfClipboard.ContainsText())
                    {
                        string current = WpfClipboard.GetText();
                        byte[] currentHash = ComputeSha256(current);
                        if (CryptographicOperations.FixedTimeEquals(currentHash, expectedHash))
                        {
                            WpfClipboard.Clear();
                        }
                    }
                }
                catch
                {
                    // Ignore clipboard contention errors from other apps.
                }
            });
        }
        catch (OperationCanceledException)
        {
            // Replaced by a newer copy operation.
        }
    }

    private static MemoryStream CreateDwordZeroStream() => new(BitConverter.GetBytes(0));

    private static byte[] ComputeSha256(string text)
        => SHA256.HashData(Encoding.UTF8.GetBytes(text));

    public void Dispose()
    {
        _clearCts?.Cancel();
        _clearCts?.Dispose();
        _clearCts = null;
    }
}
