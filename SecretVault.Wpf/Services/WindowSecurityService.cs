using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace SecretVault.Wpf.Services;

public static class WindowSecurityService {
	private const uint WDA_NONE = 0x00000000;
	private const uint WDA_EXCLUDE_FROM_CAPTURE = 0x00000011;

	[DllImport("user32.dll", SetLastError = true)]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static extern bool SetWindowDisplayAffinity(nint h_wnd, uint dw_affinity);

	public static void SetScreenCaptureProtection(Window window, bool protect) {
		nint hwnd = new WindowInteropHelper(window).Handle;
		if (hwnd == nint.Zero) return;

		_ = SetWindowDisplayAffinity(hwnd, protect ? WDA_EXCLUDE_FROM_CAPTURE : WDA_NONE);
	}
}
