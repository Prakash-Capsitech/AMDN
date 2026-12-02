using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AMDN.Infrastructure.Messaging;
using AMDN.Messaging.Envelopes;
using Xunit;

namespace AMDN.Integration.Tests;

public sealed class EnvelopeValidationTests
{
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private const string SyntheticProfile = "amdn-synthetic/1";
    private static readonly DateTimeOffset Admission = new(2026, 11, 12, 10, 0, 0, TimeSpan.Zero);
    private static readonly EnvelopeValidationPolicy CandidatePolicy = new([CandidateProfile]);
    private static readonly EnvelopeValidationPolicy SyntheticPolicy = new([SyntheticProfile]);

    [Fact]
    public void DefaultPolicyFailsClosedEvenForContractExample()
    {
        var examplePath = FindRepoFile("docs/protocols/examples/submit-message.json");
        var bytes = File.ReadAllBytes(examplePath);

        var denied = MessageSubmissionParser.Parse(bytes, Admission, EnvelopeValidationPolicy.DefaultFailClosed);
        Assert.False(denied.IsValid);
        Assert.Equal(EnvelopeValidationError.UnapprovedEncryptionProfile, denied.Error);
        Assert.Equal(400, denied.ProblemStatusCode);

        var allowed = MessageSubmissionParser.Parse(bytes, Admission, SyntheticPolicy);
        Assert.True(allowed.IsValid);
        Assert.Null(allowed.ProblemStatusCode);
        Assert.NotNull(allowed.Submission);
        Assert.Equal(EnvelopeValidationPolicy.EnvelopeVersion, allowed.Submission.Version);
        Assert.Equal("bob@tenant-b.example", allowed.Submission.Recipient.NormalizedAddress);
        Assert.Equal(SyntheticProfile, allowed.Submission.Payload.EncryptionProfile);
        Assert.Equal([0, 1, 2, 3], allowed.Submission.Payload.Ciphertext.ToArray());
        Assert.Equal(SHA256.HashData([0, 1, 2, 3]), allowed.Submission.Payload.CiphertextSha256.ToArray());
        Assert.Equal(SHA256.HashData([.. "message.send\n"u8, .. bytes]), allowed.Submission.RequestDigest.ToArray());
    }

    [Fact]
    public void RequestDigestBindsExactBytesDespiteEquivalentParsedFields()
    {
        var bytes = BuildSubmissionBytes();
        byte[] spacedBytes = [.. bytes, (byte)' ', (byte)'\n'];
        var original = MessageSubmissionParser.Parse(bytes, Admission, CandidatePolicy);
        var spaced = MessageSubmissionParser.Parse(spacedBytes, Admission, CandidatePolicy);

        Assert.True(original.IsValid);
        Assert.True(spaced.IsValid);
        Assert.NotNull(original.Submission);
        Assert.NotNull(spaced.Submission);
        Assert.Equal(original.Submission.Version, spaced.Submission.Version);
        Assert.Equal(original.Submission.ClientMessageId, spaced.Submission.ClientMessageId);
        Assert.Equal(original.Submission.ConversationId, spaced.Submission.ConversationId);
        Assert.Equal(original.Submission.Recipient, spaced.Submission.Recipient);
        Assert.Equal(original.Submission.CreatedAt, spaced.Submission.CreatedAt);
        Assert.Equal(original.Submission.ExpiresAt, spaced.Submission.ExpiresAt);
        Assert.Equal(original.Submission.Payload.ContentType, spaced.Submission.Payload.ContentType);
        Assert.Equal(original.Submission.Payload.EncryptionProfile, spaced.Submission.Payload.EncryptionProfile);
        Assert.Equal(original.Submission.Payload.Ciphertext.ToArray(), spaced.Submission.Payload.Ciphertext.ToArray());
        Assert.Equal(original.Submission.Payload.CiphertextSha256.ToArray(), spaced.Submission.Payload.CiphertextSha256.ToArray());
        Assert.Equal(SHA256.HashData([.. "message.send\n"u8, .. bytes]), original.Submission.RequestDigest.ToArray());
        Assert.Equal(SHA256.HashData([.. "message.send\n"u8, .. spacedBytes]), spaced.Submission.RequestDigest.ToArray());
        Assert.False(original.Submission.RequestDigest.Span.SequenceEqual(spaced.Submission.RequestDigest.Span));
    }

    [Fact]
    public void CandidateProfileParsesExactBoundsAndMaximumCiphertext()
    {
        var ciphertext = RandomNumberGenerator.GetBytes(EnvelopeValidationPolicy.ContractMaximumCiphertextBytes);
        var encoded = MessageSubmissionParser.EncodeBase64Url(ciphertext);
        Assert.Equal(174763, encoded.Length);

        var body = BuildSubmissionBytes(
            profile: CandidateProfile,
            ciphertext: encoded,
            expiresAt: "2026-11-13T10:00:00Z");
        var maximumBody = new byte[262144];
        Array.Fill(maximumBody, (byte)' ');
        body.CopyTo(maximumBody, 0);

        var result = MessageSubmissionParser.Parse(maximumBody, Admission, CandidatePolicy);
        Assert.True(result.IsValid);
        Assert.NotNull(result.Submission);
        Assert.Equal(ciphertext, result.Submission.Payload.Ciphertext.ToArray());
        Assert.Equal(SHA256.HashData(ciphertext), result.Submission.Payload.CiphertextSha256.ToArray());
        Assert.Equal(Admission.AddHours(24), result.Submission.ExpiresAt);
    }

    [Fact]
    public void OversizedBodyAndOversizedCiphertextReturn413()
    {
        var hugeBody = new byte[262145];
        Array.Fill(hugeBody, (byte)' ');
        var bodyResult = MessageSubmissionParser.Parse(hugeBody, Admission, CandidatePolicy);
        Assert.Equal(EnvelopeValidationError.BodyTooLarge, bodyResult.Error);
        Assert.Equal(413, bodyResult.ProblemStatusCode);

        var oversizedCiphertext = RandomNumberGenerator.GetBytes(131073);
        var oversizedBody = BuildSubmissionBytes(ciphertext: MessageSubmissionParser.EncodeBase64Url(oversizedCiphertext));
        var ctResult = MessageSubmissionParser.Parse(oversizedBody, Admission, CandidatePolicy);
        Assert.Equal(EnvelopeValidationError.CiphertextTooLarge, ctResult.Error);
        Assert.Equal(413, ctResult.ProblemStatusCode);
    }

    [Fact]
    public void EncodingMalformedJsonBomAndEmptyBodiesAreRejected()
    {
        Assert.Equal(EnvelopeValidationError.InvalidEncoding, MessageSubmissionParser.Parse([], Admission, CandidatePolicy).Error);
        Assert.Equal(EnvelopeValidationError.InvalidEncoding, MessageSubmissionParser.Parse("{not-json"u8, Admission, CandidatePolicy).Error);
        Assert.Equal(EnvelopeValidationError.InvalidEncoding, MessageSubmissionParser.Parse([0xFF, 0xFE, 0x7B, 0x7D], Admission, CandidatePolicy).Error);

        var valid = BuildSubmissionBytes();
        byte[] withBom = [0xEF, 0xBB, 0xBF, .. valid];
        Assert.Equal(EnvelopeValidationError.InvalidEncoding, MessageSubmissionParser.Parse(withBom, Admission, CandidatePolicy).Error);

        var withComment = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(valid).Replace("\"amdn-envelope/1\",", "\"amdn-envelope/1\", /*comment*/ "));
        var commentResult = MessageSubmissionParser.Parse(withComment, Admission, CandidatePolicy);
        Assert.Equal(EnvelopeValidationError.InvalidEncoding, commentResult.Error);
        Assert.Equal(400, commentResult.ProblemStatusCode);
    }

    [Fact]
    public void JsonTrailingCommaIsRejected()
    {
        var valid = Encoding.UTF8.GetString(BuildSubmissionBytes());
        var body = Encoding.UTF8.GetBytes(valid[..^1] + ",}");

        var result = MessageSubmissionParser.Parse(body, Admission, CandidatePolicy);

        Assert.Equal(EnvelopeValidationError.InvalidEncoding, result.Error);
        Assert.Equal(400, result.ProblemStatusCode);
    }

    [Fact]
    public void JsonNestingBeyondEightLevelsIsRejected()
    {
        var doc = JsonNode.Parse(BuildSubmissionBytes())!.AsObject();
        doc["payload"]!["ciphertext"] = JsonNode.Parse(new string('[', 7) + "0" + new string(']', 7));

        var result = MessageSubmissionParser.Parse(JsonSerializer.SerializeToUtf8Bytes(doc), Admission, CandidatePolicy);

        Assert.Equal(EnvelopeValidationError.InvalidEncoding, result.Error);
        Assert.Equal(400, result.ProblemStatusCode);
    }

    [Theory]
    [InlineData("version")]
    [InlineData("client_message_id")]
    [InlineData("conversation_id")]
    [InlineData("created_at")]
    [InlineData("expires_at")]
    [InlineData("address")]
    [InlineData("expected_device_id")]
    [InlineData("expected_key_id")]
    [InlineData("content_type")]
    [InlineData("encryption_profile")]
    [InlineData("ciphertext")]
    public void UnpairedSurrogatesInStringValuesReturnInvalidEncoding(string field)
    {
        var doc = JsonNode.Parse(BuildSubmissionBytes())!.AsObject();
        if (field is "address" or "expected_device_id" or "expected_key_id")
            doc["recipient"]![field] = "invalid-unicode";
        else if (field is "content_type" or "encryption_profile" or "ciphertext")
            doc["payload"]![field] = "invalid-unicode";
        else
            doc[field] = "invalid-unicode";

        foreach (var escape in new[] { "\\uD800", "\\uDC00" })
        {
            var body = Encoding.UTF8.GetBytes(doc.ToJsonString().Replace("invalid-unicode", escape));
            var result = MessageSubmissionParser.Parse(body, Admission, CandidatePolicy);

            Assert.Equal(EnvelopeValidationError.InvalidEncoding, result.Error);
            Assert.Equal(400, result.ProblemStatusCode);
            Assert.Null(result.Submission);
        }
    }

    [Theory]
    [InlineData("version")]
    [InlineData("address")]
    [InlineData("ciphertext")]
    public void UnpairedSurrogatesInPropertyNamesReturnInvalidEncoding(string field)
    {
        var valid = Encoding.UTF8.GetString(BuildSubmissionBytes());
        foreach (var escape in new[] { "\\uD800", "\\uDC00" })
        {
            var body = Encoding.UTF8.GetBytes(valid.Replace($"\"{field}\":", $"\"{escape}\":"));
            var result = MessageSubmissionParser.Parse(body, Admission, CandidatePolicy);

            Assert.Equal(EnvelopeValidationError.InvalidEncoding, result.Error);
            Assert.Equal(400, result.ProblemStatusCode);
            Assert.Null(result.Submission);
        }
    }

    [Theory]
    [InlineData("sender")]
    [InlineData("tenant_id")]
    [InlineData("user_id")]
    [InlineData("envelope_id")]
    [InlineData("plaintext")]
    [InlineData("private_key")]
    public void ForgedIdentityAndPlaintextFieldsAreRejectedAtRootAndNested(string forbiddenField)
    {
        var root = JsonNode.Parse(BuildSubmissionBytes())!.AsObject();
        root[forbiddenField] = "forged";
        Assert.Equal(EnvelopeValidationError.InvalidStructure,
            MessageSubmissionParser.Parse(JsonSerializer.SerializeToUtf8Bytes(root), Admission, CandidatePolicy).Error);

        var nested = JsonNode.Parse(BuildSubmissionBytes())!.AsObject();
        nested["payload"]!.AsObject()[forbiddenField] = "forged";
        Assert.Equal(EnvelopeValidationError.InvalidStructure,
            MessageSubmissionParser.Parse(JsonSerializer.SerializeToUtf8Bytes(nested), Admission, CandidatePolicy).Error);
    }

    [Fact]
    public void DuplicateAndUnicodeEscapedDuplicateKeysAreRejected()
    {
        var validText = Encoding.UTF8.GetString(BuildSubmissionBytes());
        var dupRoot = "{\"version\":\"amdn-envelope/1\"," + validText[1..];
        Assert.Equal(EnvelopeValidationError.InvalidStructure,
            MessageSubmissionParser.Parse(Encoding.UTF8.GetBytes(dupRoot), Admission, CandidatePolicy).Error);

        var escapedDupRoot = "{\"versi\\u006fn\":\"amdn-envelope/1\"," + validText[1..];
        Assert.Equal(EnvelopeValidationError.InvalidStructure,
            MessageSubmissionParser.Parse(Encoding.UTF8.GetBytes(escapedDupRoot), Admission, CandidatePolicy).Error);

        var escapedDupNested = validText.Replace("\"ciphertext\":", "\"cipher\\u0074ext\":\"AAEC\",\"ciphertext\":");
        Assert.Equal(EnvelopeValidationError.InvalidStructure,
            MessageSubmissionParser.Parse(Encoding.UTF8.GetBytes(escapedDupNested), Admission, CandidatePolicy).Error);
    }

    [Fact]
    public void MissingFieldsAndWrongTypesAreRejected()
    {
        Assert.Equal(EnvelopeValidationError.InvalidStructure, MessageSubmissionParser.Parse("[]"u8, Admission, CandidatePolicy).Error);
        Assert.Equal(EnvelopeValidationError.InvalidStructure, MessageSubmissionParser.Parse("null"u8, Admission, CandidatePolicy).Error);

        foreach (var field in new[] { "version", "client_message_id", "conversation_id", "recipient", "created_at", "expires_at", "payload" })
        {
            var missing = JsonNode.Parse(BuildSubmissionBytes())!.AsObject();
            missing.Remove(field);
            Assert.Equal(EnvelopeValidationError.InvalidStructure,
                MessageSubmissionParser.Parse(JsonSerializer.SerializeToUtf8Bytes(missing), Admission, CandidatePolicy).Error);
        }

        var wrongType = JsonNode.Parse(BuildSubmissionBytes())!.AsObject();
        wrongType["version"] = 123;
        Assert.Equal(EnvelopeValidationError.InvalidStructure,
            MessageSubmissionParser.Parse(JsonSerializer.SerializeToUtf8Bytes(wrongType), Admission, CandidatePolicy).Error);
    }

    [Theory]
    [InlineData("version", "amdn-envelope/2")]
    [InlineData("client_message_id", "00000000-0000-0000-0000-000000000000")]
    [InlineData("client_message_id", "11111111-1111-4111-8111-11111111111A")]
    [InlineData("conversation_id", "not-a-uuid")]
    [InlineData("created_at", "2026-11-12T10:00:00+00:00")]
    [InlineData("created_at", "2026-11-12T10:00:00z")]
    [InlineData("created_at", "2026-02-30T10:00:00Z")]
    [InlineData("expires_at", "2026-11-12 11:00:00Z")]
    [InlineData("address", "Bob@tenant-b.example")]
    [InlineData("address", "bob..smith@tenant-b.example")]
    [InlineData("address", "bob@localhost")]
    [InlineData("address", "bob@tenant.123")]
    [InlineData("expected_device_id", "00000000-0000-0000-0000-000000000000")]
    [InlineData("expected_key_id", "00000000-0000-0000-0000-000000000000")]
    [InlineData("content_type", "text/plain")]
    [InlineData("encryption_profile", "BAD/1")]
    [InlineData("encryption_profile", "amdn-mls-candidate/0")]
    [InlineData("ciphertext", "")]
    [InlineData("ciphertext", "AA==")]
    [InlineData("ciphertext", "AA+B")]
    [InlineData("ciphertext", "AA/B")]
    [InlineData("ciphertext", "A")]
    [InlineData("ciphertext", "AB")]
    public void InvalidCanonicalFieldsAndNonCanonicalBase64UrlAreRejected(string field, string badValue)
    {
        var doc = JsonNode.Parse(BuildSubmissionBytes())!.AsObject();
        if (field is "address" or "expected_device_id" or "expected_key_id")
            doc["recipient"]!.AsObject()[field] = badValue;
        else if (field is "content_type" or "encryption_profile" or "ciphertext")
            doc["payload"]!.AsObject()[field] = badValue;
        else
            doc[field] = badValue;

        var result = MessageSubmissionParser.Parse(JsonSerializer.SerializeToUtf8Bytes(doc), Admission, CandidatePolicy);
        Assert.Equal(EnvelopeValidationError.InvalidField, result.Error);
        Assert.Equal(400, result.ProblemStatusCode);
    }

    [Theory]
    [InlineData("2026-11-12T09:59:59Z")]
    [InlineData("2026-11-12T10:00:00Z")]
    [InlineData("2026-11-13T10:00:01Z")]
    public void ExpiryAtOrBeforeAdmissionOrBeyondHorizonIsRejected(string expiresAt)
    {
        var body = BuildSubmissionBytes(expiresAt: expiresAt);
        var result = MessageSubmissionParser.Parse(body, Admission, CandidatePolicy);
        Assert.Equal(EnvelopeValidationError.InvalidExpiry, result.Error);
        Assert.Equal(400, result.ProblemStatusCode);
    }

    [Fact]
    public void PolicyAndDomainModelsEnforceInvariants()
    {
        Assert.Empty(EnvelopeValidationPolicy.DefaultFailClosed.AllowedEncryptionProfiles);
        Assert.Throws<ArgumentException>(() => new EnvelopeValidationPolicy(["BAD/1"]));
        Assert.Throws<ArgumentException>(() => new EnvelopeValidationPolicy([CandidateProfile, CandidateProfile]));

        var id = Guid.NewGuid();
        var acked = new MessageStatusProjection(id, DeliveryState.DeviceAcked, 4, Admission, Admission.AddSeconds(5));
        Assert.True(acked.Delivered);
        Assert.Equal(DeliveryFailureReason.None, acked.Reason);

        var stored = new MessageStatusProjection(id, DeliveryState.InboxStored, 3, Admission, Admission.AddSeconds(2));
        Assert.False(stored.Delivered);

        var expired = new MessageStatusProjection(id, DeliveryState.Expired, 2, Admission, Admission.AddHours(1), DeliveryFailureReason.Expired);
        Assert.False(expired.Delivered);

        var failed = new MessageStatusProjection(id, DeliveryState.Failed, 2, Admission, Admission.AddSeconds(1), DeliveryFailureReason.PolicyDenied);
        Assert.False(failed.Delivered);

        Assert.Throws<ArgumentException>(() => new MessageStatusProjection(id, DeliveryState.DeviceAcked, 4, Admission, Admission.AddSeconds(5), DeliveryFailureReason.Expired));
        Assert.Throws<ArgumentException>(() => new MessageStatusProjection(id, DeliveryState.Expired, 2, Admission, Admission.AddSeconds(5), DeliveryFailureReason.None));
        Assert.Throws<ArgumentException>(() => new MessageStatusProjection(id, DeliveryState.Failed, 2, Admission, Admission.AddSeconds(5), DeliveryFailureReason.None));
        Assert.Throws<ArgumentException>(() => new MessageStatusProjection(id, DeliveryState.Accepted, 1, Admission, Admission.AddSeconds(-1)));
        Assert.Throws<ArgumentException>(() => new AcceptedEnvelope(Guid.Empty, Admission));
        Assert.Throws<ArgumentException>(() => new EnvelopeSender(Guid.Empty, id, id, id, id));

        var entry = new DirectoryEntryProjection("bob@tenant-b.example", id, id, id, id, id, 1, CandidateProfile, "AAECAw");
        Assert.Equal("bob@tenant-b.example", entry.Address);
        var maxEntry = new DirectoryEntryProjection("bob@tenant-b.example", id, id, id, id, id, 1, CandidateProfile, new string('A', DirectoryEntryProjection.MaximumPublicKeyPackageLength));
        Assert.Equal(DirectoryEntryProjection.MaximumPublicKeyPackageLength, maxEntry.PublicKeyPackage.Length);
        Assert.Throws<ArgumentException>(() => new DirectoryEntryProjection("Bob@tenant-b.example", id, id, id, id, id, 1, CandidateProfile, "AAECAw"));
        Assert.Throws<ArgumentException>(() => new DirectoryEntryProjection("bob@tenant-b.example", Guid.Empty, id, id, id, id, 1, CandidateProfile, "AAECAw"));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DirectoryEntryProjection("bob@tenant-b.example", id, id, id, id, id, 0, CandidateProfile, "AAECAw"));
        Assert.Throws<ArgumentException>(() => new DirectoryEntryProjection("bob@tenant-b.example", id, id, id, id, id, 1, "BAD/1", "AAECAw"));
        foreach (var badKey in new[] { "", "   ", "AA==", "AA+B", "AA/B", "A", "AB", new string('A', DirectoryEntryProjection.MaximumPublicKeyPackageLength + 4) })
            Assert.Throws<ArgumentException>(() => new DirectoryEntryProjection("bob@tenant-b.example", id, id, id, id, id, 1, CandidateProfile, badKey));

        Assert.True(MessagingStore.IsValidIdempotencyKey("0123456789abcdef"));
        Assert.False(MessagingStore.IsValidIdempotencyKey("short-key"));
        Assert.False(MessagingStore.IsValidIdempotencyKey("0123456789abcdef "));
        Assert.False(MessagingStore.IsValidIdempotencyKey(new string('a', 129)));
    }

    private static byte[] BuildSubmissionBytes(
        string profile = CandidateProfile,
        string ciphertext = "AAECAw",
        string expiresAt = "2026-11-12T11:00:00Z") =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = EnvelopeValidationPolicy.EnvelopeVersion,
            client_message_id = "11111111-1111-4111-8111-111111111111",
            conversation_id = "22222222-2222-4222-8222-222222222222",
            recipient = new
            {
                address = "bob@tenant-b.example",
                expected_device_id = "33333333-3333-4333-8333-333333333333",
                expected_key_id = "44444444-4444-4444-8444-444444444444"
            },
            created_at = "2026-11-12T10:00:00Z",
            expires_at = expiresAt,
            payload = new
            {
                content_type = EnvelopeValidationPolicy.ContentType,
                encryption_profile = profile,
                ciphertext
            }
        });

    private static string FindRepoFile(string relativePath)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, relativePath);
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException($"Could not locate {relativePath} above {AppContext.BaseDirectory}");
    }
}
