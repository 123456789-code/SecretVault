using System.Text.Encodings.Web;
using System.Text.Json;
using SecretVault.Core.Models;

namespace SecretVault.Core.Services;

public sealed record LegacyImportGroup(string Title, List<SecretPayload> Items);

public sealed record LegacyImportResult(int GroupsAdded, int GroupsMerged, int ItemsImported);

public static class LegacyJsonImporter
{
    private static readonly JsonSerializerOptions CompactJsonOptions = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static List<LegacyImportGroup> Parse(string jsonContent)
    {
        using var doc = JsonDocument.Parse(jsonContent, new JsonDocumentOptions
        {
            AllowTrailingCommas = true,
            CommentHandling = JsonCommentHandling.Skip
        });

        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("旧 JSON 顶层必须是一个对象（例如 { \"Google\": { ... } }）。");
        }

        var result = new List<LegacyImportGroup>();

        foreach (JsonProperty groupProp in doc.RootElement.EnumerateObject())
        {
            string groupTitle = groupProp.Name.Trim();
            if (string.IsNullOrEmpty(groupTitle)) continue;

            var items = new List<SecretPayload>();

            if (groupProp.Value.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty itemProp in groupProp.Value.EnumerateObject())
                {
                    items.Add(ParseItem(itemProp.Name.Trim(), itemProp.Value));
                }
            }
            else
            {
                items.Add(ParseItem(groupTitle, groupProp.Value));
            }

            result.Add(new LegacyImportGroup(groupTitle, items));
        }

        return result;
    }

    private static SecretPayload ParseItem(string label, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Array:
            {
                var values = new List<string>();
                foreach (JsonElement elem in element.EnumerateArray())
                {
                    values.Add(ElementToScalarString(elem));
                }

                return new SecretPayload
                {
                    Label = label,
                    Kind = SecretItemKind.CodeList,
                    Values = values
                };
            }
            case JsonValueKind.Object:
            {
                var fields = new List<SecretFieldPair>();
                foreach (JsonProperty fieldProp in element.EnumerateObject())
                {
                    fields.Add(new SecretFieldPair
                    {
                        Key = fieldProp.Name.Trim(),
                        Value = ElementToScalarString(fieldProp.Value)
                    });
                }

                return new SecretPayload
                {
                    Label = label,
                    Kind = SecretItemKind.KeyValue,
                    Fields = fields
                };
            }
            default:
                return new SecretPayload
                {
                    Label = label,
                    Kind = SecretItemKind.Single,
                    Value = ElementToScalarString(element)
                };
        }
    }

    private static string ElementToScalarString(JsonElement element)
    {
        return element.ValueKind switch
        {
            JsonValueKind.String => element.GetString() ?? string.Empty,
            JsonValueKind.Number => element.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.Null => string.Empty,
            _ => JsonSerializer.Serialize(element, CompactJsonOptions)
        };
    }
}
