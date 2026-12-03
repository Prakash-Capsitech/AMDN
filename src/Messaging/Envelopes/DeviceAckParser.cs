using System.Text;
using System.Text.Json;

namespace AMDN.Messaging.Envelopes;

// Strict UTF-8 JSON parser for OpenAPI AckRequest ({ device_id, receipt_kind: "device_stored" }).
public static class DeviceAckParser
{
    public const int MaximumBodyBytes = 4096;

    public static bool TryParse(ReadOnlySpan<byte> utf8Bytes, out DeviceAckRequest? request)
    {
        request = null;
        if (utf8Bytes.IsEmpty || utf8Bytes.Length > MaximumBodyBytes) return false;
        if (utf8Bytes.Length >= 3 && utf8Bytes[0] == 0xEF && utf8Bytes[1] == 0xBB && utf8Bytes[2] == 0xBF)
            return false;

        try
        {
            _ = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetCharCount(utf8Bytes);
        }
        catch (DecoderFallbackException)
        {
            return false;
        }

        try
        {
            var reader = new Utf8JsonReader(utf8Bytes, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4
            });

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject) return false;

            Guid deviceId = Guid.Empty;
            var hasDeviceId = false;
            string? receiptKind = null;
            var hasReceiptKind = false;

            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    if (reader.Read()) return false;
                    if (!hasDeviceId || !hasReceiptKind) return false;
                    request = new DeviceAckRequest(deviceId, receiptKind!);
                    return true;
                }

                if (reader.TokenType != JsonTokenType.PropertyName) return false;
                var name = reader.GetString();
                if (!reader.Read() || reader.TokenType != JsonTokenType.String) return false;
                var value = reader.GetString();

                switch (name)
                {
                    case "device_id":
                        if (hasDeviceId || !TryParseCanonicalUuid(value, out deviceId)) return false;
                        hasDeviceId = true;
                        break;
                    case "receipt_kind":
                        if (hasReceiptKind || !string.Equals(value, DeliveryReceiptProjection.DeviceStoredKind, StringComparison.Ordinal))
                            return false;
                        receiptKind = value;
                        hasReceiptKind = true;
                        break;
                    default:
                        return false;
                }
            }
            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryParseCanonicalUuid(string? value, out Guid id)
    {
        id = Guid.Empty;
        if (value is null || value.Length != 36) return false;
        if (!Guid.TryParseExact(value, "D", out var parsed) || parsed == Guid.Empty) return false;
        if (!string.Equals(value, parsed.ToString("D"), StringComparison.Ordinal)) return false;
        id = parsed;
        return true;
    }
}
