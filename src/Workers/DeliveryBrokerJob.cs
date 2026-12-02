using System.Text;
using System.Text.Json;
using AMDN.Infrastructure.Messaging;

namespace AMDN.Workers;

// Ciphertext-free JetStream routing job containing immutable UUID references only.
// Never carries ciphertext, plaintext, addresses, or credentials.
public sealed record DeliveryBrokerJob(
    Guid EventId,
    Guid SenderTenantId,
    Guid EnvelopeId,
    Guid RecipientTenantId,
    Guid RecipientUserId,
    Guid RecipientDeviceId,
    Guid RecipientKeyId)
{
    public const int MaximumJsonBytes = 2048;

    private static readonly string[] ExpectedFields =
    [
        "event_id",
        "sender_tenant_id",
        "envelope_id",
        "recipient_tenant_id",
        "recipient_user_id",
        "recipient_device_id",
        "recipient_key_id"
    ];

    public static DeliveryBrokerJob FromOutbox(PendingOutboxEvent outbox) => new(
        outbox.EventId,
        outbox.SenderTenantId,
        outbox.EnvelopeId,
        outbox.RecipientTenantId,
        outbox.RecipientUserId,
        outbox.RecipientDeviceId,
        outbox.RecipientKeyId);

    public byte[] SerializeUtf8() => JsonSerializer.SerializeToUtf8Bytes(new
    {
        event_id = EventId.ToString("D"),
        sender_tenant_id = SenderTenantId.ToString("D"),
        envelope_id = EnvelopeId.ToString("D"),
        recipient_tenant_id = RecipientTenantId.ToString("D"),
        recipient_user_id = RecipientUserId.ToString("D"),
        recipient_device_id = RecipientDeviceId.ToString("D"),
        recipient_key_id = RecipientKeyId.ToString("D")
    });

    public static bool TryParse(ReadOnlySpan<byte> utf8Bytes, out DeliveryBrokerJob? job)
    {
        job = null;
        if (utf8Bytes.Length == 0 || utf8Bytes.Length > MaximumJsonBytes) return false;
        if (utf8Bytes.Length >= 3 && utf8Bytes[0] == 0xEF && utf8Bytes[1] == 0xBB && utf8Bytes[2] == 0xBF) return false;

        try
        {
            _ = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetCharCount(utf8Bytes);
            using var document = JsonDocument.Parse(utf8Bytes.ToArray(), new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 2
            });

            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;

            var values = new Dictionary<string, Guid>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
            {
                if (!ExpectedFields.Contains(property.Name, StringComparer.Ordinal)
                    || property.Value.ValueKind != JsonValueKind.String
                    || !TryParseCanonicalUuid(property.Value.GetString(), out var id)
                    || !values.TryAdd(property.Name, id))
                {
                    return false;
                }
            }

            if (values.Count != ExpectedFields.Length) return false;

            job = new DeliveryBrokerJob(
                values["event_id"],
                values["sender_tenant_id"],
                values["envelope_id"],
                values["recipient_tenant_id"],
                values["recipient_user_id"],
                values["recipient_device_id"],
                values["recipient_key_id"]);
            return true;
        }
        catch (Exception exception) when (exception is JsonException or DecoderFallbackException or InvalidOperationException)
        {
            return false;
        }
    }

    private static bool TryParseCanonicalUuid(string? value, out Guid id)
    {
        id = Guid.Empty;
        return value is not null && Guid.TryParseExact(value, "D", out id) && id != Guid.Empty && value == id.ToString("D");
    }
}
