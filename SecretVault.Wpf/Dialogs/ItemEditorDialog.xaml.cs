using System.Collections.ObjectModel;
using System.Windows;
using SecretVault.Core.Models;

namespace SecretVault.Wpf.Dialogs;

public sealed class EditableFieldRow {
	public string Key { get; set; } = string.Empty;
	public string Value { get; set; } = string.Empty;
}

public partial class ItemEditorDialog : Window {
	private readonly ObservableCollection<EditableFieldRow> FieldRows = [];
	public SecretPayload? ResultPayload { get; private set; }

	public ItemEditorDialog(SecretPayload? existing = null) {
		InitializeComponent();
		Title = existing is null ? "新增二级词条" : "编辑二级词条";
		HeaderText.Text = Title;
		KeyValueRowsControl.ItemsSource = FieldRows;

		if (existing is not null) {
			LabelBox.Text = existing.Label;
			NoteBox.Text = existing.Note ?? string.Empty;

			switch (existing.Kind) {
			case SecretItemKind.CodeList:
				KindCodeListRadio.IsChecked = true;
				ContentBox.Text = string.Join(Environment.NewLine, existing.Values ?? []);
				break;
			case SecretItemKind.KeyValue:
				KindKeyValueRadio.IsChecked = true;
				foreach (SecretFieldPair field in existing.Fields ?? []) {
					FieldRows.Add(new EditableFieldRow { Key = field.Key, Value = field.Value });
				}
				break;
			default:
				KindSingleRadio.IsChecked = true;
				ContentBox.Text = existing.Value ?? string.Empty;
				break;
			}
		}

		if (FieldRows.Count == 0) {
			FieldRows.Add(new EditableFieldRow { Key = "账号", Value = string.Empty });
			FieldRows.Add(new EditableFieldRow { Key = "密码", Value = string.Empty });
		}

		UpdateKindPanels();
		Loaded += (_, _) => LabelBox.Focus();
	}

	/// <summary>
	/// 会话超时、锁屏或退入托盘时调用：立刻清空窗口中的全部明文并关闭弹窗。
	/// </summary>
	public void ForceSecureClose() {
		ResultPayload = null;
		LabelBox.Clear();
		ContentBox.Clear();
		NoteBox.Clear();
		foreach (EditableFieldRow row in FieldRows) {
			row.Key = string.Empty;
			row.Value = string.Empty;
		}
		FieldRows.Clear();
		DialogResult = false;
		Close();
	}

	private void KindRadio_Changed(object sender, RoutedEventArgs e) {
		UpdateKindPanels();
	}

	private void UpdateKindPanels() {
		if ((TextContentPanel is null) || (KeyValuePanel is null) || (ContentHintText is null)) return;

		if (KindKeyValueRadio.IsChecked == true) {
			TextContentPanel.Visibility = Visibility.Collapsed;
			KeyValuePanel.Visibility = Visibility.Visible;
		}
		else {
			TextContentPanel.Visibility = Visibility.Visible;
			KeyValuePanel.Visibility = Visibility.Collapsed;
			ContentHintText.Text = KindCodeListRadio.IsChecked == true
				? "恢复码列表（每行一条，空行自动忽略，保留每行原始字符）"
				: "敏感值内容（按原文保存，完整保留首尾空白、制表符与换行）";
		}
	}

	private void AddFieldRow_Click(object sender, RoutedEventArgs e) {
		FieldRows.Add(new EditableFieldRow());
	}

	private void RemoveFieldRow_Click(object sender, RoutedEventArgs e) {
		if (sender is System.Windows.Controls.Button { Tag: EditableFieldRow row }) {
			FieldRows.Remove(row);
		}
	}

	private void Save_Click(object sender, RoutedEventArgs e) {
		string label = LabelBox.Text.Trim();
		if (string.IsNullOrEmpty(label)) {
			System.Windows.MessageBox.Show(this, "请填写二级词条名称。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
			return;
		}

		string? note = string.IsNullOrWhiteSpace(NoteBox.Text) ? null : NoteBox.Text.Trim();

		if (KindKeyValueRadio.IsChecked == true) {
			List<SecretFieldPair> fields = FieldRows
				.Where(row => !string.IsNullOrEmpty(row.Key) || !string.IsNullOrEmpty(row.Value))
				.Select(row => new SecretFieldPair {
					Key = row.Key,
					Value = row.Value
				})
				.ToList();

			if (fields.Count == 0) {
				System.Windows.MessageBox.Show(this, "请至少填写一个有效字段。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
				return;
			}

			ResultPayload = new SecretPayload {
				Label = label,
				Kind = SecretItemKind.KeyValue,
				Fields = fields,
				Note = note
			};
		}
		else if (KindCodeListRadio.IsChecked == true) {
			List<string> lines = ContentBox.Text
				.Replace("\r\n", "\n")
				.Replace("\r", "\n")
				.Split('\n')
				.Where(line => line.Length > 0)
				.ToList();

			if (lines.Count == 0) {
				System.Windows.MessageBox.Show(this, "请填写至少一条恢复码。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
				return;
			}

			ResultPayload = new SecretPayload {
				Label = label,
				Kind = SecretItemKind.CodeList,
				Values = lines,
				Note = note
			};
		}
		else {
			string raw_value = ContentBox.Text;
			if (raw_value.Length == 0) {
				System.Windows.MessageBox.Show(this, "请填写敏感内容。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
				return;
			}

			ResultPayload = new SecretPayload {
				Label = label,
				Kind = SecretItemKind.Single,
				Value = raw_value,
				Note = note
			};
		}

		DialogResult = true;
	}

	private void Cancel_Click(object sender, RoutedEventArgs e) {
		DialogResult = false;
	}
}
