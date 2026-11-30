using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace SecretVault.Wpf.Services;

public static class WindowSecurityService
{
    private const uint WdaNone = 0x00000000;
    private const uint WdaExcludeFromCapture = 0x00000011;

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowDisplayAffinity(nint hWnd, uint dwAffinity);

    public static void SetScreenCaptureProtection(Window window, bool protect)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == nint.Zero) return;

        SetWindowDisplayAffinity(hwnd, protect ? WdaExcludeFromCapture : WdaNone);
    }
}
