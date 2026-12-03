using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using AMDN.Identity.Membership;
using AMDN.Messaging.Envelopes;
using Npgsql;
using NpgsqlTypes;

namespace AMDN.Infrastructure.Messaging;

public sealed record MessageSubmissionOutcome(
    int StatusCode,
    AcceptedEnvelope? Accepted = null,
    bool Replayed = false,
    EnvelopeValidationError ValidationError = EnvelopeValidationError.None);

public sealed record MessageStatusOutcome(int StatusCode, MessageStatusProjection? Status = null);

public sealed record DirectoryResolutionOutcome(int StatusCode, DirectoryEntryProjection? Entry = null);

public sealed record DeliveryAckOutcome(
    int StatusCode,
    DeliveryReceiptProjection? Receipt = null,
    bool Duplicate = false,
    string? Reason = null);

public sealed record InboxReadOutcome(int StatusCode, InboxPageProjection? Page = null);

// Messaging persistence bridge over the execute-only amdn_messaging_app pool.
// Gateway maps HTTP routes over this store only when MessagingApi is explicitly enabled.
public sealed class MessagingStore(NpgsqlDataSource messagingDatabase)
{
    public async Task<int> AuthorizeActionAsync(
        ClaimsPrincipal caller,
        Guid selectedTenant,
        string action,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);

        var subject = VerifiedExternalSubject.FromPrincipal(caller);
        if (subject is null) return 401;
        if (selectedTenant == Guid.Empty
            || action is not ("message.send" or "message.status" or "directory.resolve" or "inbox.read" or "delivery.ack"))
            return 400;

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_messaging.authorize_action(@tenant,@issuer,@subject,@action)::text",
            command =>
            {
                command.Parameters.AddWithValue("tenant", selectedTenant);
                command.Parameters.AddWithValue("issuer", subject.Issuer);
                command.Parameters.AddWithValue("subject", subject.Subject);
                command.Parameters.AddWithValue("action", action);
            },
            cancellationToken);

        return document.RootElement.GetProperty("outcome").GetString() switch
        {
            "ok" => 200,
            "invalid_request" => 400,
            "forbidden" => 403,
            "not_found" => 404,
            _ => throw new InvalidOperationException("Unexpected messaging authorization outcome.")
        };
    }

    public async Task<MessageSubmissionOutcome> SubmitAsync(
        ClaimsPrincipal caller,
        Guid selectedTenant,
        string idempotencyKey,
        ReadOnlyMemory<byte> rawBody,
        EnvelopeValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(policy);

        var subject = VerifiedExternalSubject.FromPrincipal(caller);
        if (subject is null) return new MessageSubmissionOutcome(401);
        if (selectedTenant == Guid.Empty || !IsValidIdempotencyKey(idempotencyKey))
            return new MessageSubmissionOutcome(400, ValidationError: EnvelopeValidationError.InvalidField);

        var validation = MessageSubmissionParser.Parse(rawBody.Span, DateTimeOffset.UtcNow, policy);
        if (!validation.IsValid)
            return new MessageSubmissionOutcome(validation.ProblemStatusCode!.Value, ValidationError: validation.Error);

        var submission = validation.Submission!;
        using var document = await ExecuteFunctionAsync(
            """
            SELECT amdn_messaging.submit_message(
              @tenant,@issuer,@subject,@key,@digest,@client_message_id,@conversation_id,
              @recipient_address,@expected_device_id,@expected_key_id,
              @envelope_version,@content_type,@encryption_profile,@ciphertext,
              @client_created_at,@expires_at)::text
            """,
            command =>
            {
                command.Parameters.AddWithValue("tenant", selectedTenant);
                command.Parameters.AddWithValue("issuer", subject.Issuer);
                command.Parameters.AddWithValue("subject", subject.Subject);
                command.Parameters.AddWithValue("key", idempotencyKey);
                command.Parameters.Add("digest", NpgsqlDbType.Bytea).Value = submission.RequestDigest.ToArray();
                command.Parameters.AddWithValue("client_message_id", submission.ClientMessageId);
                command.Parameters.AddWithValue("conversation_id", submission.ConversationId);
                command.Parameters.AddWithValue("recipient_address", submission.Recipient.NormalizedAddress);
                command.Parameters.AddWithValue("expected_device_id", submission.Recipient.ExpectedDeviceId);
                command.Parameters.AddWithValue("expected_key_id", submission.Recipient.ExpectedKeyId);
                command.Parameters.AddWithValue("envelope_version", submission.Version);
                command.Parameters.AddWithValue("content_type", submission.Payload.ContentType);
                command.Parameters.AddWithValue("encryption_profile", submission.Payload.EncryptionProfile);
                command.Parameters.Add("ciphertext", NpgsqlDbType.Bytea).Value = submission.Payload.Ciphertext.ToArray();
                command.Parameters.Add("client_created_at", NpgsqlDbType.TimestampTz).Value = submission.CreatedAt.ToUniversalTime();
                command.Parameters.Add("expires_at", NpgsqlDbType.TimestampTz).Value = submission.ExpiresAt.ToUniversalTime();
            },
            cancellationToken);

        var root = document.RootElement;
        return root.GetProperty("outcome").GetString() switch
        {
            "ok" => new MessageSubmissionOutcome(
                202,
                new AcceptedEnvelope(
                    root.GetProperty("envelope_id").GetGuid(),
                    ParseTimestamp(root.GetProperty("accepted_at").GetString()!)),
                root.GetProperty("replayed").GetBoolean()),
            "invalid_request" => new MessageSubmissionOutcome(400),
            "forbidden" => new MessageSubmissionOutcome(403),
            "not_found" => new MessageSubmissionOutcome(404),
            "conflict" => new MessageSubmissionOutcome(409),
            _ => throw new InvalidOperationException("Unexpected messaging submission outcome.")
        };
    }

    public async Task<MessageStatusOutcome> ReadStatusAsync(
        ClaimsPrincipal caller,
        Guid selectedTenant,
        Guid envelopeId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);

        var subject = VerifiedExternalSubject.FromPrincipal(caller);
        if (subject is null) return new MessageStatusOutcome(401);
        if (selectedTenant == Guid.Empty || envelopeId == Guid.Empty) return new MessageStatusOutcome(400);

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_messaging.read_message_status(@tenant,@issuer,@subject,@envelope_id)::text",
            command =>
            {
                command.Parameters.AddWithValue("tenant", selectedTenant);
                command.Parameters.AddWithValue("issuer", subject.Issuer);
                command.Parameters.AddWithValue("subject", subject.Subject);
                command.Parameters.AddWithValue("envelope_id", envelopeId);
            },
            cancellationToken);

        var root = document.RootElement;
        return root.GetProperty("outcome").GetString() switch
        {
            "ok" => BuildStatusOutcome(root),
            "invalid_request" => new MessageStatusOutcome(400),
            "forbidden" => new MessageStatusOutcome(403),
            "not_found" => new MessageStatusOutcome(404),
            _ => throw new InvalidOperationException("Unexpected message status outcome.")
        };
    }

    public async Task<DirectoryResolutionOutcome> ResolveDirectoryAsync(
        ClaimsPrincipal caller,
        Guid selectedTenant,
        string normalizedAddress,
        EnvelopeValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(policy);

        var subject = VerifiedExternalSubject.FromPrincipal(caller);
        if (subject is null) return new DirectoryResolutionOutcome(401);
        if (selectedTenant == Guid.Empty || !EnvelopeValidationPolicy.IsValidNormalizedAddress(normalizedAddress))
            return new DirectoryResolutionOutcome(400);

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_messaging.resolve_directory(@tenant,@issuer,@subject,@address)::text",
            command =>
            {
                command.Parameters.AddWithValue("tenant", selectedTenant);
                command.Parameters.AddWithValue("issuer", subject.Issuer);
                command.Parameters.AddWithValue("subject", subject.Subject);
                command.Parameters.AddWithValue("address", normalizedAddress);
            },
            cancellationToken);

        var root = document.RootElement;
        return root.GetProperty("outcome").GetString() switch
        {
            "ok" => BuildDirectoryOutcome(root, policy),
            "invalid_request" => new DirectoryResolutionOutcome(400),
            "forbidden" => new DirectoryResolutionOutcome(403),
            "not_found" => new DirectoryResolutionOutcome(404),
            _ => throw new InvalidOperationException("Unexpected directory resolution outcome.")
        };
    }

    public async Task<DeliveryAckOutcome> AcknowledgeDeliveryAsync(
        ClaimsPrincipal caller,
        Guid selectedTenant,
        Guid deliveryId,
        Guid deviceId,
        string receiptKind = DeliveryReceiptProjection.DeviceStoredKind,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);

        var subject = VerifiedExternalSubject.FromPrincipal(caller);
        if (subject is null) return new DeliveryAckOutcome(401);
        if (selectedTenant == Guid.Empty || deliveryId == Guid.Empty || deviceId == Guid.Empty
            || !string.Equals(receiptKind, DeliveryReceiptProjection.DeviceStoredKind, StringComparison.Ordinal))
        {
            return new DeliveryAckOutcome(400);
        }

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_messaging.acknowledge_delivery(@tenant,@issuer,@subject,@delivery_id,@device_id,@receipt_kind)::text",
            command =>
            {
                command.Parameters.AddWithValue("tenant", selectedTenant);
                command.Parameters.AddWithValue("issuer", subject.Issuer);
                command.Parameters.AddWithValue("subject", subject.Subject);
                command.Parameters.AddWithValue("delivery_id", deliveryId);
                command.Parameters.AddWithValue("device_id", deviceId);
                command.Parameters.AddWithValue("receipt_kind", receiptKind);
            },
            cancellationToken);

        var root = document.RootElement;
        return root.GetProperty("outcome").GetString() switch
        {
            "ok" => new DeliveryAckOutcome(
                200,
                new DeliveryReceiptProjection(
                    root.GetProperty("receipt_id").GetGuid(),
                    root.GetProperty("delivery_id").GetGuid(),
                    root.GetProperty("device_id").GetGuid(),
                    root.GetProperty("receipt_kind").GetString()!,
                    ParseTimestamp(root.GetProperty("received_at").GetString()!)),
                root.TryGetProperty("duplicate", out var dup) && dup.GetBoolean()),
            "invalid_request" => new DeliveryAckOutcome(400),
            "forbidden" => new DeliveryAckOutcome(403),
            "not_found" => new DeliveryAckOutcome(404),
            "conflict" => new DeliveryAckOutcome(
                409,
                Reason: root.TryGetProperty("reason", out var reason) && reason.ValueKind == JsonValueKind.String
                    ? reason.GetString()
                    : null),
            _ => throw new InvalidOperationException("Unexpected delivery acknowledgment outcome.")
        };
    }

    public async Task<InboxReadOutcome> ReadInboxAsync(
        ClaimsPrincipal caller,
        Guid selectedTenant,
        int limit,
        string? cursor,
        ReadOnlyMemory<byte> cursorKey,
        TimeSpan cursorRetention,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (cursorKey.Length != InboxCursorCodec.KeySizeBytes)
            throw new ArgumentException("Inbox cursor key must be exactly 32 bytes.", nameof(cursorKey));
        if (cursorRetention < TimeSpan.FromMilliseconds(1) || cursorRetention > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(cursorRetention));

        var subject = VerifiedExternalSubject.FromPrincipal(caller);
        if (subject is null) return new InboxReadOutcome(401);
        if (selectedTenant == Guid.Empty || limit is < 1 or > 100)
            return new InboxReadOutcome(400);

        InboxCursorToken? parsedCursor = null;
        if (cursor is not null)
        {
            if (!InboxCursorCodec.TryDecode(cursor, cursorKey.Span, selectedTenant, out parsedCursor) || parsedCursor is null)
                return new InboxReadOutcome(400);
        }

        using var document = await ExecuteFunctionAsync(
            """
            SELECT amdn_messaging.read_inbox(
              @tenant,@issuer,@subject,@limit,
              @expected_user,@expected_device,@after_seq,@after_delivery,@cursor_expires)::text
            """,
            command =>
            {
                command.Parameters.AddWithValue("tenant", selectedTenant);
                command.Parameters.AddWithValue("issuer", subject.Issuer);
                command.Parameters.AddWithValue("subject", subject.Subject);
                command.Parameters.AddWithValue("limit", limit);
                command.Parameters.Add("expected_user", NpgsqlDbType.Uuid).Value = parsedCursor is null ? DBNull.Value : parsedCursor.UserId;
                command.Parameters.Add("expected_device", NpgsqlDbType.Uuid).Value = parsedCursor is null ? DBNull.Value : parsedCursor.DeviceId;
                command.Parameters.Add("after_seq", NpgsqlDbType.Bigint).Value = parsedCursor is null ? DBNull.Value : parsedCursor.AfterVisibilitySeq;
                command.Parameters.Add("after_delivery", NpgsqlDbType.Uuid).Value = parsedCursor is null ? DBNull.Value : parsedCursor.AfterDeliveryId;
                command.Parameters.Add("cursor_expires", NpgsqlDbType.TimestampTz).Value = parsedCursor is null ? DBNull.Value : parsedCursor.ExpiresAt.ToUniversalTime();
            },
            cancellationToken);

        var root = document.RootElement;
        return root.GetProperty("outcome").GetString() switch
        {
            "ok" => BuildInboxOutcome(root, selectedTenant, parsedCursor, cursorKey.Span, cursorRetention),
            "invalid_request" => new InboxReadOutcome(400),
            "forbidden" => new InboxReadOutcome(403),
            "not_found" => new InboxReadOutcome(404),
            "cursor_expired" => new InboxReadOutcome(410),
            _ => throw new InvalidOperationException("Unexpected inbox read outcome.")
        };
    }

    public static bool IsValidIdempotencyKey(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length is < 16 or > 128) return false;
        foreach (var ch in value)
            if (ch is < '!' or > '~') return false;
        return true;
    }

    private async Task<JsonDocument> ExecuteFunctionAsync(string sql, Action<NpgsqlCommand> bind, CancellationToken cancellationToken)
    {
        await using var connection = await messagingDatabase.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        bind(command);
        var payload = (string)(await command.ExecuteScalarAsync(cancellationToken)
            ?? throw new InvalidOperationException("Messaging function returned no response."));
        await transaction.CommitAsync(cancellationToken);
        return JsonDocument.Parse(payload);
    }

    private static MessageStatusOutcome BuildStatusOutcome(JsonElement root)
    {
        var state = ParseState(root.GetProperty("state").GetString()!);
        var reason = ParseReason(root.GetProperty("reason").GetString()!);
        var projection = new MessageStatusProjection(
            root.GetProperty("envelope_id").GetGuid(),
            state,
            root.GetProperty("state_version").GetInt64(),
            ParseTimestamp(root.GetProperty("accepted_at").GetString()!),
            ParseTimestamp(root.GetProperty("updated_at").GetString()!),
            reason);
        if (projection.Delivered != root.GetProperty("delivered").GetBoolean())
            throw new InvalidOperationException("Inconsistent message delivery status projection.");
        return new MessageStatusOutcome(200, projection);
    }

    private static DirectoryResolutionOutcome BuildDirectoryOutcome(JsonElement root, EnvelopeValidationPolicy policy)
    {
        var profile = root.GetProperty("encryption_profile").GetString()!;
        // Fail closed when a stored key profile is not enabled by the explicit opt-in policy.
        if (!policy.IsProfileAllowed(profile))
            return new DirectoryResolutionOutcome(404);

        var publicKeyBytes = Convert.FromHexString(root.GetProperty("public_key_hex").GetString()!);
        var projection = new DirectoryEntryProjection(
            root.GetProperty("address").GetString()!,
            root.GetProperty("tenant_id").GetGuid(),
            root.GetProperty("user_id").GetGuid(),
            root.GetProperty("postman_id").GetGuid(),
            root.GetProperty("device_id").GetGuid(),
            root.GetProperty("key_id").GetGuid(),
            root.GetProperty("identity_version").GetInt64(),
            profile,
            MessageSubmissionParser.EncodeBase64Url(publicKeyBytes));
        return new DirectoryResolutionOutcome(200, projection);
    }

    private static InboxReadOutcome BuildInboxOutcome(
        JsonElement root,
        Guid tenantId,
        InboxCursorToken? previousCursor,
        ReadOnlySpan<byte> cursorKey,
        TimeSpan cursorRetention)
    {
        var items = new List<InboxItemProjection>();
        foreach (var item in root.GetProperty("items").EnumerateArray())
        {
            var recipientDeviceId = item.GetProperty("recipient_device_id").GetGuid();
            var recipientKeyId = item.GetProperty("recipient_key_id").GetGuid();
            var ciphertextBytes = Convert.FromHexString(item.GetProperty("ciphertext_hex").GetString()!);
            var sender = new EnvelopeSender(
                item.GetProperty("sender_tenant_id").GetGuid(),
                item.GetProperty("sender_user_id").GetGuid(),
                item.GetProperty("sender_postman_id").GetGuid(),
                item.GetProperty("sender_device_id").GetGuid(),
                item.GetProperty("sender_key_id").GetGuid());
            var recipient = new RecipientSnapshot(
                item.GetProperty("recipient_address").GetString()!,
                recipientDeviceId,
                recipientKeyId);
            var envelope = new InboxEnvelopeProjection(
                item.GetProperty("envelope_id").GetGuid(),
                sender,
                item.GetProperty("envelope_version").GetString()!,
                item.GetProperty("client_message_id").GetGuid(),
                item.GetProperty("conversation_id").GetGuid(),
                recipient,
                ParseTimestamp(item.GetProperty("client_created_at").GetString()!),
                ParseTimestamp(item.GetProperty("expires_at").GetString()!),
                item.GetProperty("content_type").GetString()!,
                item.GetProperty("encryption_profile").GetString()!,
                MessageSubmissionParser.EncodeBase64Url(ciphertextBytes),
                ParseTimestamp(item.GetProperty("accepted_at").GetString()!));
            items.Add(new InboxItemProjection(
                item.GetProperty("delivery_id").GetGuid(),
                recipientDeviceId,
                recipientKeyId,
                ParseState(item.GetProperty("state").GetString()!),
                item.GetProperty("state_version").GetInt64(),
                envelope));
        }

        string? nextCursor = null;
        if (root.GetProperty("has_more").GetBoolean())
        {
            var userId = root.GetProperty("user_id").GetGuid();
            var deviceId = root.GetProperty("device_id").GetGuid();
            var serverTime = ParseTimestamp(root.GetProperty("server_time").GetString()!);
            var lastSeq = root.GetProperty("last_visibility_seq").GetInt64();
            var lastDeliveryId = root.GetProperty("last_delivery_id").GetGuid();
            var maxExpires = serverTime + cursorRetention;
            var expiresAt = previousCursor is not null && previousCursor.ExpiresAt < maxExpires
                ? previousCursor.ExpiresAt
                : maxExpires;
            var issuedAt = previousCursor is not null ? previousCursor.IssuedAt : serverTime;
            var issuedMs = issuedAt.ToUnixTimeMilliseconds();
            // Ensure expiresAt > issuedAt even if clock skewed slightly backward.
            if (expiresAt.ToUnixTimeMilliseconds() <= issuedMs)
                expiresAt = DateTimeOffset.FromUnixTimeMilliseconds(issuedMs + 1);
            nextCursor = InboxCursorCodec.Encode(
                new InboxCursorToken(tenantId, userId, deviceId, lastSeq, lastDeliveryId, issuedAt, expiresAt),
                cursorKey);
        }

        return new InboxReadOutcome(200, new InboxPageProjection(items, nextCursor));
    }

    private static DateTimeOffset ParseTimestamp(string value) =>
        DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    private static DeliveryState ParseState(string value) => value switch
    {
        "ACCEPTED" => DeliveryState.Accepted,
        "QUEUED" => DeliveryState.Queued,
        "INBOX_STORED" => DeliveryState.InboxStored,
        "DEVICE_ACKED" => DeliveryState.DeviceAcked,
        "EXPIRED" => DeliveryState.Expired,
        "FAILED" => DeliveryState.Failed,
        _ => throw new InvalidOperationException("Unexpected message delivery state.")
    };

    private static DeliveryFailureReason ParseReason(string value) => value switch
    {
        "none" => DeliveryFailureReason.None,
        "expired" => DeliveryFailureReason.Expired,
        "policy_denied" => DeliveryFailureReason.PolicyDenied,
        "identity_changed" => DeliveryFailureReason.IdentityChanged,
        "retry_exhausted" => DeliveryFailureReason.RetryExhausted,
        "routing_unavailable" => DeliveryFailureReason.RoutingUnavailable,
        _ => throw new InvalidOperationException("Unexpected message failure reason.")
    };
}
