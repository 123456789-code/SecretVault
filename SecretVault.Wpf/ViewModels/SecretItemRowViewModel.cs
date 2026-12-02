using System.ComponentModel;
using System.Runtime.CompilerServices;
using SecretVault.Core.Models;

namespace SecretVault.Wpf.ViewModels;

public sealed class GroupCardViewModel {
	public string Id { get; init; } = string.Empty;
	public string Title { get; init; } = string.Empty;
	public int ItemCount { get; init; }
	public string Subtitle => $"{ItemCount} 条加密记录 · 更新于 {UpdatedAtLocal}";
	public string UpdatedAtLocal { get; init; } = string.Empty;
}

public sealed class SecretItemRowViewModel : INotifyPropertyChanged {
	private bool IsRevealedValue;

	public string Id => Item.Id;
	public DecryptedSecretItem Item { get; }
	public bool CanEdit { get; }
	public string Label => Item.Payload.Label;
	public string KindBadge => Item.Payload.GetSummaryBadge();
	public string? Note => Item.Payload.Note;
	public bool HasNote => !string.IsNullOrWhiteSpace(Note);

	public bool IsRevealed {
		get => IsRevealedValue;
		set {
			if (IsRevealedValue == value) return;
			IsRevealedValue = value;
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

	public SecretItemRowViewModel(DecryptedSecretItem item, bool can_edit = true) {
		Item = item;
		CanEdit = can_edit;
	}

	private string FormatRevealedContent() {
		SecretPayload payload = Item.Payload;
		return payload.Kind switch {
			SecretItemKind.Single => payload.Value ?? string.Empty,
			SecretItemKind.CodeList => string.Join(
				Environment.NewLine,
				(payload.Values ?? []).Select((val, idx) => $"[{idx + 1:00}]  {val}")),
			SecretItemKind.KeyValue => string.Join(
				Environment.NewLine,
				(payload.Fields ?? []).Select(field => $"{field.Key}:  {field.Value}")),
			_ => string.Empty
		};
	}

	public event PropertyChangedEventHandler? PropertyChanged;

	private void OnPropertyChanged([CallerMemberName] string? name = null) {
		PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
	}
}
