using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sufficit.Identity.STS.Controllers;

/// <summary>
/// Reads and writes the <c>scope</c> client metadata of RFC 7591 section 2: a
/// string of space-separated scope values. An array of strings is also read,
/// because some clients send one.
/// </summary>
internal sealed class SpaceDelimitedScopeConverter : JsonConverter<List<string>?>
{
    public override List<string>? Read(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        switch (reader.TokenType)
        {
            case JsonTokenType.Null:
                return null;
            case JsonTokenType.String:
                return (reader.GetString() ?? string.Empty)
                    .Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .ToList();
            case JsonTokenType.StartArray:
                var values = new List<string>();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                {
                    if (reader.TokenType != JsonTokenType.String)
                        throw new JsonException("scope must be a string of space-separated values.");
                    if (reader.GetString() is { Length: > 0 } value)
                        values.Add(value);
                }

                return values;
            default:
                throw new JsonException("scope must be a string of space-separated values.");
        }
    }

    public override void Write(
        Utf8JsonWriter writer, List<string>? value, JsonSerializerOptions options)
    {
        if (value is null)
            writer.WriteNullValue();
        else
            writer.WriteStringValue(string.Join(' ', value));
    }
}
