using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AMDN.Messaging.Envelopes;

// Strict parser and validator for SubmitMessage JSON bytes.
// Rejects oversized bodies/ciphertext, malformed UTF-8, BOMs, duplicate keys (including
// Unicode-escaped duplicates), unknown fields, noncanonical UUIDs/base64url/timestamps,
// invalid expiry windows and unapproved encryption profiles without echoing caller input.
public static partial class MessageSubmissionParser
{
    private const string OperationPrefix = "message.send\n";
    private static readonly string[] RootFields = ["version", "client_message_id", "conversation_id", "recipient", "created_at", "expires_at", "payload"];
    private static readonly string[] RecipientFields = ["address", "expected_device_id", "expected_key_id"];
    private static readonly string[] PayloadFields = ["content_type", "encryption_profile", "ciphertext"];
    private static readonly string[] TimestampFormats =
    [
        "yyyy-MM-dd'T'HH:mm:ss'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.f'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.ff'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.ffff'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.fffff'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"
    ];

    [GeneratedRegex("\\A\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,7})?Z\\z", RegexOptions.CultureInvariant)]
    private static partial Regex UtcTimestampPattern();

    public static EnvelopeValidationResult Parse(ReadOnlySpan<byte> bodyBytes, DateTimeOffset admissionTime, EnvelopeValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (bodyBytes.Length == 0) return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidEncoding);
        if (bodyBytes.Length > EnvelopeValidationPolicy.ContractMaximumBodyBytes) return EnvelopeValidationResult.Failure(EnvelopeValidationError.BodyTooLarge);
        if (bodyBytes.Length >= 3 && bodyBytes[0] == 0xEF && bodyBytes[1] == 0xBB && bodyBytes[2] == 0xBF)
            return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidEncoding);

        try
        {
            _ = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetCharCount(bodyBytes);

            using var document = JsonDocument.Parse(bodyBytes.ToArray(), new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 8
            });

            var root = document.RootElement;
            if (!HasUniqueObjectNames(root) || !HasExactFields(root, RootFields))
                return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidStructure);

            var recipient = root.GetProperty("recipient");
            var payload = root.GetProperty("payload");
            if (!HasExactFields(recipient, RecipientFields) || !HasExactFields(payload, PayloadFields))
                return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidStructure);

            if (!TryGetString(root, "version", out var version)
                || !TryGetString(root, "client_message_id", out var clientMessageIdText)
                || !TryGetString(root, "conversation_id", out var conversationIdText)
                || !TryGetString(root, "created_at", out var createdAtText)
                || !TryGetString(root, "expires_at", out var expiresAtText)
                || !TryGetString(recipient, "address", out var address)
                || !TryGetString(recipient, "expected_device_id", out var expectedDeviceIdText)
                || !TryGetString(recipient, "expected_key_id", out var expectedKeyIdText)
                || !TryGetString(payload, "content_type", out var contentType)
                || !TryGetString(payload, "encryption_profile", out var encryptionProfile)
                || !TryGetString(payload, "ciphertext", out var ciphertextEncoded))
                return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidStructure);

            var maxEncodedCiphertext = (EnvelopeValidationPolicy.ContractMaximumCiphertextBytes * 8 + 5) / 6;
            if (ciphertextEncoded.Length > maxEncodedCiphertext)
                return EnvelopeValidationResult.Failure(EnvelopeValidationError.CiphertextTooLarge);

            if (version != EnvelopeValidationPolicy.EnvelopeVersion
                || !TryParseCanonicalUuid(clientMessageIdText, out var clientMessageId)
                || !TryParseCanonicalUuid(conversationIdText, out var conversationId)
                || !EnvelopeValidationPolicy.IsValidNormalizedAddress(address)
                || !TryParseCanonicalUuid(expectedDeviceIdText, out var expectedDeviceId)
                || !TryParseCanonicalUuid(expectedKeyIdText, out var expectedKeyId)
                || !TryParseUtcTimestamp(createdAtText, out var createdAt)
                || !TryParseUtcTimestamp(expiresAtText, out var expiresAt)
                || contentType != EnvelopeValidationPolicy.ContentType
                || !EnvelopeValidationPolicy.IsValidProfileSyntax(encryptionProfile))
                return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidField);

            if (!policy.IsProfileAllowed(encryptionProfile))
                return EnvelopeValidationResult.Failure(EnvelopeValidationError.UnapprovedEncryptionProfile);

            var admittedUtc = admissionTime.ToUniversalTime();
            if (expiresAt <= admittedUtc || expiresAt > admittedUtc + EnvelopeValidationPolicy.ContractMaximumExpiryHorizon)
                return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidExpiry);

            var decoded = DecodeCanonicalBase64Url(ciphertextEncoded);
            if (decoded.Error != EnvelopeValidationError.None)
                return EnvelopeValidationResult.Failure(decoded.Error);

            var ciphertextBytes = decoded.Bytes!;
            var ciphertextSha256 = SHA256.HashData(ciphertextBytes);
            var requestDigest = ComputeRequestDigest(bodyBytes);

            return EnvelopeValidationResult.Success(new ValidatedMessageSubmission(
                version,
                clientMessageId,
                conversationId,
                new RecipientSnapshot(address, expectedDeviceId, expectedKeyId),
                createdAt,
                expiresAt,
                new EncryptedPayload(contentType, encryptionProfile, ciphertextBytes, ciphertextSha256),
                requestDigest));
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or DecoderFallbackException or FormatException)
        {
            return EnvelopeValidationResult.Failure(EnvelopeValidationError.InvalidEncoding);
        }
    }

    public static byte[] ComputeRequestDigest(ReadOnlySpan<byte> bodyBytes)
    {
        var prefix = Encoding.UTF8.GetBytes(OperationPrefix);
        var buffer = new byte[prefix.Length + bodyBytes.Length];
        prefix.CopyTo(buffer, 0);
        bodyBytes.CopyTo(buffer.AsSpan(prefix.Length));
        return SHA256.HashData(buffer);
    }

    public static string EncodeBase64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool IsValidCanonicalBase64Url(string? text, int maximumLength) =>
        TryDecodeCanonicalBase64Url(text, maximumLength, out _);

    public static bool TryDecodeCanonicalBase64Url(string? text, int maximumLength, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrEmpty(text) || maximumLength < 1 || text.Length > maximumLength || text.Length % 4 == 1)
            return false;
        foreach (var c in text)
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) return false;

        var padded = text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - text.Length % 4) % 4);
        byte[] decoded;
        try { decoded = Convert.FromBase64String(padded); }
        catch (FormatException) { return false; }

        if (decoded.Length == 0 || EncodeBase64Url(decoded) != text) return false;
        bytes = decoded;
        return true;
    }

    private static (EnvelopeValidationError Error, byte[]? Bytes) DecodeCanonicalBase64Url(string text)
    {
        if (!TryDecodeCanonicalBase64Url(text, int.MaxValue, out var bytes))
            return (EnvelopeValidationError.InvalidField, null);
        if (bytes.Length > EnvelopeValidationPolicy.ContractMaximumCiphertextBytes)
            return (EnvelopeValidationError.CiphertextTooLarge, null);
        return (EnvelopeValidationError.None, bytes);
    }

    private static bool TryParseCanonicalUuid(string value, out Guid id) =>
        Guid.TryParseExact(value, "D", out id) && id != Guid.Empty && value == id.ToString("D");

    private static bool TryParseUtcTimestamp(string value, out DateTimeOffset timestamp)
    {
        if (!UtcTimestampPattern().IsMatch(value))
        {
            timestamp = default;
            return false;
        }
        return DateTimeOffset.TryParseExact(value, TimestampFormats, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out timestamp);
    }

    private static bool TryGetString(JsonElement obj, string name, out string value)
    {
        if (obj.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.String)
        {
            value = element.GetString()!;
            return true;
        }
        value = "";
        return false;
    }

    private static bool HasExactFields(JsonElement value, string[] required)
    {
        if (value.ValueKind != JsonValueKind.Object) return false;
        var count = 0;
        foreach (var property in value.EnumerateObject())
        {
            if (!required.Contains(property.Name, StringComparer.Ordinal)) return false;
            count++;
        }
        return count == required.Length;
    }

    private static bool HasUniqueObjectNames(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
                if (!names.Add(property.Name) || !HasUniqueObjectNames(property.Value)) return false;
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var element in value.EnumerateArray())
                if (!HasUniqueObjectNames(element)) return false;
        }
        return true;
    }
}
