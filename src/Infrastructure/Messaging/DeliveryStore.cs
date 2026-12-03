using System.Globalization;
using System.Text.Json;
using Npgsql;

namespace AMDN.Infrastructure.Messaging;

// Ciphertext-free outbox routing job claimed by the delivery worker.
public sealed record PendingOutboxEvent(
    Guid EventId,
    Guid SenderTenantId,
    Guid SenderUserId,
    Guid EnvelopeId,
    string EventType,
    long AggregateVersion,
    Guid RecipientTenantId,
    Guid RecipientUserId,
    Guid RecipientDeviceId,
    Guid RecipientKeyId,
    int Attempts,
    DateTimeOffset CreatedAt);

public sealed record OutboxPublishResult(string Outcome, bool AlreadyPublished, string? EnvelopeState);

public sealed record InboxDeliveryResult(string Outcome, Guid? DeliveryId, string? Reason, bool Duplicate);

public sealed record DeliveryFailureResult(string Outcome, string? Reason, string? CurrentState);

public sealed record ExpirySweepResult(int InboxExpired, int EnvelopeExpired, int TotalExpired);

// Execute-only persistence bridge for F3 background delivery workers (amdn_delivery_worker).
public sealed class DeliveryStore(NpgsqlDataSource deliveryDatabase)
{
    public async Task<IReadOnlyList<PendingOutboxEvent>> ClaimPendingOutboxAsync(int limit = 20, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, 100);

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_delivery.claim_pending_outbox(@limit)::text",
            command => command.Parameters.AddWithValue("limit", limit),
            cancellationToken);

        var root = document.RootElement;
        if (root.GetProperty("outcome").GetString() != "ok")
            throw new InvalidOperationException("Unexpected outbox claim outcome.");

        var list = new List<PendingOutboxEvent>();
        foreach (var item in root.GetProperty("events").EnumerateArray())
        {
            list.Add(new PendingOutboxEvent(
                item.GetProperty("event_id").GetGuid(),
                item.GetProperty("sender_tenant_id").GetGuid(),
                item.GetProperty("sender_user_id").GetGuid(),
                item.GetProperty("envelope_id").GetGuid(),
                item.GetProperty("event_type").GetString()!,
                item.GetProperty("aggregate_version").GetInt64(),
                item.GetProperty("recipient_tenant_id").GetGuid(),
                item.GetProperty("recipient_user_id").GetGuid(),
                item.GetProperty("recipient_device_id").GetGuid(),
                item.GetProperty("recipient_key_id").GetGuid(),
                item.GetProperty("attempts").GetInt32(),
                ParseTimestamp(item.GetProperty("created_at").GetString()!)));
        }
        return list;
    }

    public async Task<OutboxPublishResult> MarkOutboxPublishedAsync(Guid eventId, CancellationToken cancellationToken = default)
    {
        if (eventId == Guid.Empty) return new OutboxPublishResult("invalid_request", false, null);

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_delivery.mark_outbox_published(@event_id)::text",
            command => command.Parameters.AddWithValue("event_id", eventId),
            cancellationToken);

        var root = document.RootElement;
        var outcome = root.GetProperty("outcome").GetString()!;
        var already = root.TryGetProperty("already_published", out var ap) && ap.GetBoolean();
        var state = root.TryGetProperty("envelope_state", out var st) ? st.GetString() : null;
        return new OutboxPublishResult(outcome, already, state);
    }

    public async Task<InboxDeliveryResult> DeliverToInboxAsync(
        Guid eventId,
        Guid senderTenantId,
        Guid envelopeId,
        Guid recipientTenantId,
        Guid recipientUserId,
        Guid recipientDeviceId,
        Guid recipientKeyId,
        CancellationToken cancellationToken = default)
    {
        if (eventId == Guid.Empty || senderTenantId == Guid.Empty || envelopeId == Guid.Empty
            || recipientTenantId == Guid.Empty || recipientUserId == Guid.Empty
            || recipientDeviceId == Guid.Empty || recipientKeyId == Guid.Empty)
        {
            return new InboxDeliveryResult("invalid_request", null, null, false);
        }

        using var document = await ExecuteFunctionAsync(
            """
            SELECT amdn_delivery.deliver_to_inbox(
              @event_id,@sender_tenant_id,@envelope_id,
              @recipient_tenant_id,@recipient_user_id,@recipient_device_id,@recipient_key_id)::text
            """,
            command =>
            {
                command.Parameters.AddWithValue("event_id", eventId);
                command.Parameters.AddWithValue("sender_tenant_id", senderTenantId);
                command.Parameters.AddWithValue("envelope_id", envelopeId);
                command.Parameters.AddWithValue("recipient_tenant_id", recipientTenantId);
                command.Parameters.AddWithValue("recipient_user_id", recipientUserId);
                command.Parameters.AddWithValue("recipient_device_id", recipientDeviceId);
                command.Parameters.AddWithValue("recipient_key_id", recipientKeyId);
            },
            cancellationToken);

        var root = document.RootElement;
        var outcome = root.GetProperty("outcome").GetString()!;
        Guid? deliveryId = root.TryGetProperty("delivery_id", out var d) && d.ValueKind == JsonValueKind.String ? d.GetGuid() : null;
        var reason = root.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null;
        var duplicate = root.TryGetProperty("duplicate", out var dup) && dup.GetBoolean();
        return new InboxDeliveryResult(outcome, deliveryId, reason, duplicate);
    }

    public async Task<DeliveryFailureResult> RecordDeliveryFailureAsync(
        Guid eventId,
        Guid senderTenantId,
        Guid envelopeId,
        string reason,
        CancellationToken cancellationToken = default)
    {
        if (eventId == Guid.Empty || senderTenantId == Guid.Empty || envelopeId == Guid.Empty
            || reason is not ("retry_exhausted" or "routing_unavailable"))
        {
            return new DeliveryFailureResult("invalid_request", null, null);
        }

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_delivery.record_delivery_failure(@event_id,@sender_tenant_id,@envelope_id,@reason)::text",
            command =>
            {
                command.Parameters.AddWithValue("event_id", eventId);
                command.Parameters.AddWithValue("sender_tenant_id", senderTenantId);
                command.Parameters.AddWithValue("envelope_id", envelopeId);
                command.Parameters.AddWithValue("reason", reason);
            },
            cancellationToken);

        var root = document.RootElement;
        var outcome = root.GetProperty("outcome").GetString()!;
        var recordedReason = root.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null;
        var currentState = root.TryGetProperty("current_state", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
        return new DeliveryFailureResult(outcome, recordedReason, currentState);
    }

    public async Task<ExpirySweepResult> ExpireDueDeliveriesAsync(int limit = 50, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, 100);

        using var document = await ExecuteFunctionAsync(
            "SELECT amdn_delivery.expire_due_deliveries(@limit)::text",
            command => command.Parameters.AddWithValue("limit", limit),
            cancellationToken);

        var root = document.RootElement;
        if (root.GetProperty("outcome").GetString() != "ok")
            throw new InvalidOperationException("Unexpected expiry sweep outcome.");

        return new ExpirySweepResult(
            root.GetProperty("inbox_expired").GetInt32(),
            root.GetProperty("envelope_expired").GetInt32(),
            root.GetProperty("total_expired").GetInt32());
    }

    private async Task<JsonDocument> ExecuteFunctionAsync(string sql, Action<NpgsqlCommand> bind, CancellationToken cancellationToken)
    {
        await using var connection = await deliveryDatabase.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        bind(command);
        var payload = (string)(await command.ExecuteScalarAsync(cancellationToken)
            ?? throw new InvalidOperationException("Delivery function returned no response."));
        await transaction.CommitAsync(cancellationToken);
        return JsonDocument.Parse(payload);
    }

    private static DateTimeOffset ParseTimestamp(string value) =>
        DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
}
