using System.ComponentModel;
using System.Runtime.CompilerServices;
using SecretVault.Core.Models;

namespace SecretVault.Wpf.ViewModels;

public sealed class GroupCardViewModel
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public int ItemCount { get; init; }
    public string Subtitle => $"{ItemCount} 条加密记录 · 更新于 {UpdatedAtLocal}";
    public string UpdatedAtLocal { get; init; } = string.Empty;
}

public sealed class SecretItemRowViewModel : INotifyPropertyChanged
{
    private bool _isRevealed;

    public string Id => Item.Id;
    public DecryptedSecretItem Item { get; }
    public bool CanEdit { get; }
    public string Label => Item.Payload.Label;
    public string KindBadge => Item.Payload.GetSummaryBadge();
    public string? Note => Item.Payload.Note;
    public bool HasNote => !string.IsNullOrWhiteSpace(Note);

    public bool IsRevealed
    {
        get => _isRevealed;
        set
        {
            if (_isRevealed == value) return;
            _isRevealed = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(DisplayContent));
            OnPropertyChanged(nameof(HoldHint));
        }
    }

    public string DisplayContent => IsRevealed
        ? FormatRevealedContent()
        : "••••••••••••••••••••••••";

    public string HoldHint => IsRevealed
        ? "松开鼠标立即隐藏"
        : "按住此区域查看明文";

    public SecretItemRowViewModel(DecryptedSecretItem item, bool canEdit = true)
    {
        Item = item;
        CanEdit = canEdit;
    }

    private string FormatRevealedContent()
    {
        var payload = Item.Payload;
        return payload.Kind switch
        {
            SecretItemKind.Single => payload.Value ?? string.Empty,
            SecretItemKind.CodeList => string.Join(
                Environment.NewLine,
                (payload.Values ?? []).Select((v, idx) => $"[{idx + 1:00}]  {v}")),
            SecretItemKind.KeyValue => string.Join(
                Environment.NewLine,
                (payload.Fields ?? []).Select(f => $"{f.Key}:  {f.Value}")),
            _ => string.Empty
        };
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
