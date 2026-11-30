using System.Text.Json.Serialization;

namespace SecretVault.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SecretItemKind
{
    Single,
    CodeList,
    KeyValue
}

public sealed class SecretFieldPair
{
    [JsonPropertyName("key")]
    public string Key { get; set; } = string.Empty;

    [JsonPropertyName("value")]
    public string Value { get; set; } = string.Empty;
}

public sealed class SecretPayload
{
    [JsonPropertyName("label")]
    public string Label { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public SecretItemKind Kind { get; set; } = SecretItemKind.Single;

    [JsonPropertyName("value")]
    public string? Value { get; set; }

    [JsonPropertyName("values")]
    public List<string>? Values { get; set; }

    [JsonPropertyName("fields")]
    public List<SecretFieldPair>? Fields { get; set; }

    [JsonPropertyName("note")]
    public string? Note { get; set; }

    public string FormatForCopy()
    {
        return Kind switch
        {
            SecretItemKind.Single => Value ?? string.Empty,
            SecretItemKind.CodeList => string.Join(Environment.NewLine, Values ?? []),
            SecretItemKind.KeyValue => string.Join(
                Environment.NewLine,
                (Fields ?? []).Select(f => $"{f.Key}: {f.Value}")),
            _ => string.Empty
        };
    }

    public string GetSummaryBadge()
    {
        return Kind switch
        {
            SecretItemKind.Single => "单值",
            SecretItemKind.CodeList => $"{Values?.Count ?? 0} 条码",
            SecretItemKind.KeyValue => $"{Fields?.Count ?? 0} 字段",
            _ => string.Empty
        };
    }
}

public sealed class DecryptedSecretItem
{
    public string Id { get; init; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; init; }
    public SecretPayload Payload { get; init; } = new();
}
