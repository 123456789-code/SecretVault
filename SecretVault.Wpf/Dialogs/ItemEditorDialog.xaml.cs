using System.Collections.ObjectModel;
using System.Windows;
using SecretVault.Core.Models;

namespace SecretVault.Wpf.Dialogs;

public sealed class EditableFieldRow
{
    public string Key { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
}

public partial class ItemEditorDialog : Window
{
    private readonly ObservableCollection<EditableFieldRow> _fieldRows = [];
    public SecretPayload? ResultPayload { get; private set; }

    public ItemEditorDialog(SecretPayload? existing = null)
    {
        InitializeComponent();
        Title = existing is null ? "新增二级词条" : "编辑二级词条";
        HeaderText.Text = Title;
        KeyValueRowsControl.ItemsSource = _fieldRows;

        if (existing is not null)
        {
            LabelBox.Text = existing.Label;
            NoteBox.Text = existing.Note ?? string.Empty;

            switch (existing.Kind)
            {
                case SecretItemKind.CodeList:
                    KindCodeListRadio.IsChecked = true;
                    ContentBox.Text = string.Join(Environment.NewLine, existing.Values ?? []);
                    break;
                case SecretItemKind.KeyValue:
                    KindKeyValueRadio.IsChecked = true;
                    foreach (var field in existing.Fields ?? [])
                    {
                        _fieldRows.Add(new EditableFieldRow { Key = field.Key, Value = field.Value });
                    }
                    break;
                default:
                    KindSingleRadio.IsChecked = true;
                    ContentBox.Text = existing.Value ?? string.Empty;
                    break;
            }
        }

        if (_fieldRows.Count == 0)
        {
            _fieldRows.Add(new EditableFieldRow { Key = "账号", Value = string.Empty });
            _fieldRows.Add(new EditableFieldRow { Key = "密码", Value = string.Empty });
        }

        UpdateKindPanels();
        Loaded += (_, _) => LabelBox.Focus();
    }

    /// <summary>
    /// 会话超时、锁屏或退入托盘时调用：立刻清空窗口中的全部明文并关闭弹窗。
    /// </summary>
    public void ForceSecureClose()
    {
        ResultPayload = null;
        LabelBox.Clear();
        ContentBox.Clear();
        NoteBox.Clear();
        foreach (var row in _fieldRows)
        {
            row.Key = string.Empty;
            row.Value = string.Empty;
        }
        _fieldRows.Clear();
        DialogResult = false;
        Close();
    }

    private void KindRadio_Changed(object sender, RoutedEventArgs e) => UpdateKindPanels();

    private void UpdateKindPanels()
    {
        if (TextContentPanel is null || KeyValuePanel is null || ContentHintText is null) return;

        if (KindKeyValueRadio.IsChecked == true)
        {
            TextContentPanel.Visibility = Visibility.Collapsed;
            KeyValuePanel.Visibility = Visibility.Visible;
        }
        else
        {
            TextContentPanel.Visibility = Visibility.Visible;
            KeyValuePanel.Visibility = Visibility.Collapsed;
            ContentHintText.Text = KindCodeListRadio.IsChecked == true
                ? "恢复码列表（每行一条，空行自动忽略，保留每行原始字符）"
                : "敏感值内容（按原文保存，完整保留首尾空白、制表符与换行）";
        }
    }

    private void AddFieldRow_Click(object sender, RoutedEventArgs e)
    {
        _fieldRows.Add(new EditableFieldRow());
    }

    private void RemoveFieldRow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button { Tag: EditableFieldRow row })
        {
            _fieldRows.Remove(row);
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        string label = LabelBox.Text.Trim();
        if (string.IsNullOrEmpty(label))
        {
            System.Windows.MessageBox.Show(this, "请填写二级词条名称。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string? note = string.IsNullOrWhiteSpace(NoteBox.Text) ? null : NoteBox.Text.Trim();

        if (KindKeyValueRadio.IsChecked == true)
        {
            var fields = _fieldRows
                .Where(r => !string.IsNullOrEmpty(r.Key) || !string.IsNullOrEmpty(r.Value))
                .Select(r => new SecretFieldPair
                {
                    Key = r.Key,
                    Value = r.Value
                })
                .ToList();

            if (fields.Count == 0)
            {
                System.Windows.MessageBox.Show(this, "请至少填写一个有效字段。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            ResultPayload = new SecretPayload
            {
                Label = label,
                Kind = SecretItemKind.KeyValue,
                Fields = fields,
                Note = note
            };
        }
        else if (KindCodeListRadio.IsChecked == true)
        {
            // 按换行拆分，仅跳过完全空行，不对每条恢复码执行破坏性 Trim
            var lines = ContentBox.Text
                .Replace("\r\n", "\n")
                .Replace("\r", "\n")
                .Split('\n')
                .Where(line => line.Length > 0)
                .ToList();

            if (lines.Count == 0)
            {
                System.Windows.MessageBox.Show(this, "请填写至少一条恢复码。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            ResultPayload = new SecretPayload
            {
                Label = label,
                Kind = SecretItemKind.CodeList,
                Values = lines,
                Note = note
            };
        }
        else
        {
            // 单值密码严格按原文保存，不执行 Trim()
            string rawValue = ContentBox.Text;
            if (rawValue.Length == 0)
            {
                System.Windows.MessageBox.Show(this, "请填写敏感内容。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            ResultPayload = new SecretPayload
            {
                Label = label,
                Kind = SecretItemKind.Single,
                Value = rawValue,
                Note = note
            };
        }

        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
