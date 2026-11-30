using System.Windows;
using SecretVault.Core.Models;

namespace SecretVault.Wpf.Dialogs;

public partial class ItemEditorDialog : Window
{
    public SecretPayload? ResultPayload { get; private set; }

    public ItemEditorDialog(SecretPayload? existing = null)
    {
        InitializeComponent();
        Title = existing is null ? "新增二级词条" : "编辑二级词条";
        HeaderText.Text = Title;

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
                    ContentBox.Text = string.Join(
                        Environment.NewLine,
                        (existing.Fields ?? []).Select(f => $"{f.Key}: {f.Value}"));
                    break;
                default:
                    KindSingleRadio.IsChecked = true;
                    ContentBox.Text = existing.Value ?? string.Empty;
                    break;
            }
        }

        UpdateHint();
        Loaded += (_, _) => LabelBox.Focus();
    }

    private void KindRadio_Changed(object sender, RoutedEventArgs e) => UpdateHint();

    private void UpdateHint()
    {
        if (ContentHintText is null) return;

        if (KindCodeListRadio.IsChecked == true)
        {
            ContentHintText.Text = "恢复码列表（每行一条，空行自动忽略）";
        }
        else if (KindKeyValueRadio.IsChecked == true)
        {
            ContentHintText.Text = "键值对列表（每行一条，格式：字段名: 值，支持中文冒号）";
        }
        else
        {
            ContentHintText.Text = "敏感值内容（密码 / 密钥 / Token）";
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

        string rawContent = ContentBox.Text.Trim();
        if (string.IsNullOrEmpty(rawContent))
        {
            System.Windows.MessageBox.Show(this, "请填写敏感内容。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string? note = string.IsNullOrWhiteSpace(NoteBox.Text) ? null : NoteBox.Text.Trim();

        if (KindCodeListRadio.IsChecked == true)
        {
            var lines = rawContent
                .Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();

            ResultPayload = new SecretPayload
            {
                Label = label,
                Kind = SecretItemKind.CodeList,
                Values = lines,
                Note = note
            };
        }
        else if (KindKeyValueRadio.IsChecked == true)
        {
            var lines = rawContent
                .Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            var fields = new List<SecretFieldPair>();
            foreach (string line in lines)
            {
                int sep = line.IndexOfAny([':', '：']);
                if (sep > 0)
                {
                    fields.Add(new SecretFieldPair
                    {
                        Key = line[..sep].Trim(),
                        Value = line[(sep + 1)..].Trim()
                    });
                }
                else
                {
                    fields.Add(new SecretFieldPair
                    {
                        Key = "内容",
                        Value = line
                    });
                }
            }

            ResultPayload = new SecretPayload
            {
                Label = label,
                Kind = SecretItemKind.KeyValue,
                Fields = fields,
                Note = note
            };
        }
        else
        {
            ResultPayload = new SecretPayload
            {
                Label = label,
                Kind = SecretItemKind.Single,
                Value = rawContent,
                Note = note
            };
        }

        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
