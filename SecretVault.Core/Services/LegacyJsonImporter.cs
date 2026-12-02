using System.Text.Encodings.Web;
using System.Text.Json;
using SecretVault.Core.Models;

namespace SecretVault.Core.Services;

public sealed class LegacyImportGroup {
	public string Title { get; init; } = string.Empty;
	public List<SecretPayload> Items { get; init; } = [];
}

public sealed class LegacyImportResult {
	public int GroupsAdded { get; init; }
	public int GroupsMerged { get; init; }
	public int ItemsImported { get; init; }
}

public static class LegacyJsonImporter {
	private static readonly JsonSerializerOptions CompactJsonOptions = new() {
		WriteIndented = false,
		Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
	};

	public static List<LegacyImportGroup> Parse(string json_content) {
		using var doc = JsonDocument.Parse(json_content, new JsonDocumentOptions {
			AllowTrailingCommas = true,
			CommentHandling = JsonCommentHandling.Skip
		});

		if (doc.RootElement.ValueKind != JsonValueKind.Object) {
			throw new InvalidDataException("旧 JSON 顶层必须是一个对象（例如 { \"Google\": { ... } }）。");
		}

		var result = new List<LegacyImportGroup>();

		foreach (JsonProperty group_prop in doc.RootElement.EnumerateObject()) {
			string group_title = group_prop.Name.Trim();
			if (string.IsNullOrEmpty(group_title)) continue;

			var items = new List<SecretPayload>();

			if (group_prop.Value.ValueKind == JsonValueKind.Object) {
				foreach (JsonProperty item_prop in group_prop.Value.EnumerateObject()) {
					items.Add(ParseItem(item_prop.Name.Trim(), item_prop.Value));
				}
			}
			else {
				items.Add(ParseItem(group_title, group_prop.Value));
			}

			result.Add(new LegacyImportGroup {
				Title = group_title,
				Items = items
			});
		}

		return result;
	}

	private static SecretPayload ParseItem(string label, JsonElement element) {
		switch (element.ValueKind) {
		case JsonValueKind.Array: {
			var values = new List<string>();
			foreach (JsonElement elem in element.EnumerateArray()) {
				values.Add(ElementToScalarString(elem));
			}

			return new SecretPayload {
				Label = label,
				Kind = SecretItemKind.CodeList,
				Values = values
			};
		}
		case JsonValueKind.Object: {
			var fields = new List<SecretFieldPair>();
			foreach (JsonProperty field_prop in element.EnumerateObject()) {
				fields.Add(new SecretFieldPair {
					Key = field_prop.Name.Trim(),
					Value = ElementToScalarString(field_prop.Value)
				});
			}

			return new SecretPayload {
				Label = label,
				Kind = SecretItemKind.KeyValue,
				Fields = fields
			};
		}
		default:
			return new SecretPayload {
				Label = label,
				Kind = SecretItemKind.Single,
				Value = ElementToScalarString(element)
			};
		}
	}

	private static string ElementToScalarString(JsonElement element) {
		return element.ValueKind switch {
			JsonValueKind.String => element.GetString() ?? string.Empty,
			JsonValueKind.Number => element.GetRawText(),
			JsonValueKind.True => "true",
			JsonValueKind.False => "false",
			JsonValueKind.Null => string.Empty,
			_ => JsonSerializer.Serialize(element, CompactJsonOptions)
		};
	}
}
