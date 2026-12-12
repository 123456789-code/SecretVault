using System.Windows;

namespace SecretVault.Wpf.Dialogs;

public partial class PasswordPromptDialog : Window {
	public string ResultPassword { get; private set; } = string.Empty;

	public PasswordPromptDialog(string title, string prompt) {
		InitializeComponent();
		Title = title;
		PromptLabel.Text = prompt;
		Loaded += (_, _) => InputBox.Focus();
		Closed += (_, _) => InputBox.Clear();
	}

	private void Ok_Click(object sender, RoutedEventArgs e) {
		if (string.IsNullOrEmpty(InputBox.Password)) {
			System.Windows.MessageBox.Show(this, "请输入主口令。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		ResultPassword = InputBox.Password;
		InputBox.Clear();
		DialogResult = true;
	}

	private void Cancel_Click(object sender, RoutedEventArgs e) {
		ResultPassword = string.Empty;
		InputBox.Clear();
		DialogResult = false;
	}
}
