namespace AMDN.Messaging.Envelopes;

public enum DeliveryState
{
    Accepted,
    Queued,
    InboxStored,
    DeviceAcked,
    Expired,
    Failed
}

public enum DeliveryFailureReason
{
    None,
    Expired,
    PolicyDenied,
    IdentityChanged,
    RetryExhausted,
    RoutingUnavailable
}

public enum EnvelopeValidationError
{
    None,
    BodyTooLarge,
    CiphertextTooLarge,
    InvalidEncoding,
    InvalidStructure,
    InvalidField,
    InvalidExpiry,
    UnapprovedEncryptionProfile
}

// Recipient routing target plus expected immutable device/key binding.
public sealed record RecipientSnapshot(string NormalizedAddress, Guid ExpectedDeviceId, Guid ExpectedKeyId);

// Opaque sealed payload metadata; never holds plaintext or private keys.
public sealed record EncryptedPayload(string ContentType, string EncryptionProfile,
    ReadOnlyMemory<byte> Ciphertext, ReadOnlyMemory<byte> CiphertextSha256);

// Validated client submission plus exact-byte idempotency digest.
// Sender identity and server envelope ID are always derived separately on the server.
public sealed record ValidatedMessageSubmission(
    string Version,
    Guid ClientMessageId,
    Guid ConversationId,
    RecipientSnapshot Recipient,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    EncryptedPayload Payload,
    ReadOnlyMemory<byte> RequestDigest);

// Server-derived authenticated sender identity; never constructed from request JSON.
public sealed record EnvelopeSender
{
    public Guid TenantId { get; }
    public Guid UserId { get; }
    public Guid PostmanId { get; }
    public Guid DeviceId { get; }
    public Guid KeyId { get; }

    public EnvelopeSender(Guid tenantId, Guid userId, Guid postmanId, Guid deviceId, Guid keyId)
    {
        if (tenantId == Guid.Empty) throw new ArgumentException("Tenant ID must be non-empty.", nameof(tenantId));
        if (userId == Guid.Empty) throw new ArgumentException("User ID must be non-empty.", nameof(userId));
        if (postmanId == Guid.Empty) throw new ArgumentException("Postman ID must be non-empty.", nameof(postmanId));
        if (deviceId == Guid.Empty) throw new ArgumentException("Device ID must be non-empty.", nameof(deviceId));
        if (keyId == Guid.Empty) throw new ArgumentException("Key ID must be non-empty.", nameof(keyId));
        (TenantId, UserId, PostmanId, DeviceId, KeyId) = (tenantId, userId, postmanId, deviceId, keyId);
    }
}

// Server admission projection matching the OpenAPI Accepted schema.
public sealed record AcceptedEnvelope
{
    public Guid EnvelopeId { get; }
    public string State => "ACCEPTED";
    public DateTimeOffset AcceptedAt { get; }

    public AcceptedEnvelope(Guid envelopeId, DateTimeOffset acceptedAt)
    {
        if (envelopeId == Guid.Empty) throw new ArgumentException("Envelope ID must be non-empty.", nameof(envelopeId));
        EnvelopeId = envelopeId;
        AcceptedAt = acceptedAt.ToUniversalTime();
    }
}

// Sender-visible status projection enforcing the OpenAPI MessageStatus allOf invariants.
public sealed record MessageStatusProjection
{
    public Guid EnvelopeId { get; }
    public DeliveryState State { get; }
    public long StateVersion { get; }
    public DateTimeOffset AcceptedAt { get; }
    public DateTimeOffset UpdatedAt { get; }
    public bool Delivered { get; }
    public DeliveryFailureReason Reason { get; }

    public MessageStatusProjection(Guid envelopeId, DeliveryState state, long stateVersion,
        DateTimeOffset acceptedAt, DateTimeOffset updatedAt, DeliveryFailureReason reason = DeliveryFailureReason.None)
    {
        if (envelopeId == Guid.Empty) throw new ArgumentException("Envelope ID must be non-empty.", nameof(envelopeId));
        if (stateVersion is < 1 or > 9007199254740991) throw new ArgumentOutOfRangeException(nameof(stateVersion));
        if (updatedAt < acceptedAt) throw new ArgumentException("Updated time cannot precede acceptance time.", nameof(updatedAt));
        ValidateStateAndReason(state, reason);

        EnvelopeId = envelopeId;
        State = state;
        StateVersion = stateVersion;
        AcceptedAt = acceptedAt.ToUniversalTime();
        UpdatedAt = updatedAt.ToUniversalTime();
        Delivered = state == DeliveryState.DeviceAcked;
        Reason = reason;
    }

    private static void ValidateStateAndReason(DeliveryState state, DeliveryFailureReason reason)
    {
        var valid = state switch
        {
            DeliveryState.Accepted or DeliveryState.Queued or DeliveryState.InboxStored or DeliveryState.DeviceAcked =>
                reason == DeliveryFailureReason.None,
            DeliveryState.Expired => reason == DeliveryFailureReason.Expired,
            DeliveryState.Failed => reason is DeliveryFailureReason.PolicyDenied or DeliveryFailureReason.IdentityChanged
                or DeliveryFailureReason.RetryExhausted or DeliveryFailureReason.RoutingUnavailable,
            _ => false
        };
        if (!valid) throw new ArgumentException("Delivery failure reason is incompatible with delivery state.", nameof(reason));
    }
}

// Public directory resolution projection matching the OpenAPI DirectoryEntry schema.
public sealed record DirectoryEntryProjection
{
    public const int MaximumPublicKeyPackageLength = 32768;

    public string Address { get; }
    public Guid TenantId { get; }
    public Guid UserId { get; }
    public Guid PostmanId { get; }
    public Guid DeviceId { get; }
    public Guid KeyId { get; }
    public long IdentityVersion { get; }
    public string EncryptionProfile { get; }
    public string PublicKeyPackage { get; }

    public DirectoryEntryProjection(
        string address,
        Guid tenantId,
        Guid userId,
        Guid postmanId,
        Guid deviceId,
        Guid keyId,
        long identityVersion,
        string encryptionProfile,
        string publicKeyPackage)
    {
        if (!EnvelopeValidationPolicy.IsValidNormalizedAddress(address))
            throw new ArgumentException("Address must be a canonical normalized address.", nameof(address));
        if (tenantId == Guid.Empty) throw new ArgumentException("Tenant ID must be non-empty.", nameof(tenantId));
        if (userId == Guid.Empty) throw new ArgumentException("User ID must be non-empty.", nameof(userId));
        if (postmanId == Guid.Empty) throw new ArgumentException("Postman ID must be non-empty.", nameof(postmanId));
        if (deviceId == Guid.Empty) throw new ArgumentException("Device ID must be non-empty.", nameof(deviceId));
        if (keyId == Guid.Empty) throw new ArgumentException("Key ID must be non-empty.", nameof(keyId));
        if (identityVersion is < 1 or > 9007199254740991) throw new ArgumentOutOfRangeException(nameof(identityVersion));
        if (!EnvelopeValidationPolicy.IsValidProfileSyntax(encryptionProfile))
            throw new ArgumentException("Encryption profile syntax is invalid.", nameof(encryptionProfile));
        if (!MessageSubmissionParser.IsValidCanonicalBase64Url(publicKeyPackage, MaximumPublicKeyPackageLength))
            throw new ArgumentException("Public key package must be canonical unpadded base64url within 32768 characters.", nameof(publicKeyPackage));

        Address = address;
        TenantId = tenantId;
        UserId = userId;
        PostmanId = postmanId;
        DeviceId = deviceId;
        KeyId = keyId;
        IdentityVersion = identityVersion;
        EncryptionProfile = encryptionProfile;
        PublicKeyPackage = publicKeyPackage;
    }
}

// Recipient device storage receipt projection matching the OpenAPI Receipt schema.
// DEVICE_ACKED claims durable sealed storage on the addressed active device, never decryption or reading.
public sealed record DeliveryReceiptProjection
{
    public const string DeviceStoredKind = "device_stored";

    public Guid ReceiptId { get; }
    public Guid DeliveryId { get; }
    public Guid DeviceId { get; }
    public string ReceiptKind { get; }
    public DateTimeOffset ReceivedAt { get; }

    public DeliveryReceiptProjection(
        Guid receiptId,
        Guid deliveryId,
        Guid deviceId,
        string receiptKind,
        DateTimeOffset receivedAt)
    {
        if (receiptId == Guid.Empty) throw new ArgumentException("Receipt ID must be non-empty.", nameof(receiptId));
        if (deliveryId == Guid.Empty) throw new ArgumentException("Delivery ID must be non-empty.", nameof(deliveryId));
        if (deviceId == Guid.Empty) throw new ArgumentException("Device ID must be non-empty.", nameof(deviceId));
        if (!string.Equals(receiptKind, DeviceStoredKind, StringComparison.Ordinal))
            throw new ArgumentException("Receipt kind must be 'device_stored'.", nameof(receiptKind));

        ReceiptId = receiptId;
        DeliveryId = deliveryId;
        DeviceId = deviceId;
        ReceiptKind = receiptKind;
        ReceivedAt = receivedAt.ToUniversalTime();
    }
}

// Validated AckRequest payload matching OpenAPI AckRequest.
public sealed record DeviceAckRequest
{
    public Guid DeviceId { get; }
    public string ReceiptKind { get; }

    public DeviceAckRequest(Guid deviceId, string receiptKind)
    {
        if (deviceId == Guid.Empty) throw new ArgumentException("Device ID must be non-empty.", nameof(deviceId));
        if (!string.Equals(receiptKind, DeliveryReceiptProjection.DeviceStoredKind, StringComparison.Ordinal))
            throw new ArgumentException("Receipt kind must be 'device_stored'.", nameof(receiptKind));
        DeviceId = deviceId;
        ReceiptKind = receiptKind;
    }
}

// Sealed envelope view embedded in OpenAPI InboxItem (matching OpenAPI Envelope schema).
public sealed record InboxEnvelopeProjection(
    Guid EnvelopeId,
    EnvelopeSender Sender,
    string Version,
    Guid ClientMessageId,
    Guid ConversationId,
    RecipientSnapshot Recipient,
    DateTimeOffset ClientCreatedAt,
    DateTimeOffset ExpiresAt,
    string ContentType,
    string EncryptionProfile,
    string CiphertextBase64Url,
    DateTimeOffset AcceptedAt);

// Recipient inbox item matching OpenAPI InboxItem schema (INBOX_STORED or DEVICE_ACKED only).
public sealed record InboxItemProjection
{
    public Guid DeliveryId { get; }
    public Guid RecipientDeviceId { get; }
    public Guid RecipientKeyId { get; }
    public DeliveryState State { get; }
    public long StateVersion { get; }
    public InboxEnvelopeProjection Envelope { get; }

    public InboxItemProjection(
        Guid deliveryId,
        Guid recipientDeviceId,
        Guid recipientKeyId,
        DeliveryState state,
        long stateVersion,
        InboxEnvelopeProjection envelope)
    {
        if (deliveryId == Guid.Empty) throw new ArgumentException("Delivery ID must be non-empty.", nameof(deliveryId));
        if (recipientDeviceId == Guid.Empty) throw new ArgumentException("Recipient device ID must be non-empty.", nameof(recipientDeviceId));
        if (recipientKeyId == Guid.Empty) throw new ArgumentException("Recipient key ID must be non-empty.", nameof(recipientKeyId));
        if (state is not (DeliveryState.InboxStored or DeliveryState.DeviceAcked))
            throw new ArgumentException("Inbox items must be INBOX_STORED or DEVICE_ACKED.", nameof(state));
        if (stateVersion is < 1 or > 9007199254740991) throw new ArgumentOutOfRangeException(nameof(stateVersion));
        ArgumentNullException.ThrowIfNull(envelope);

        DeliveryId = deliveryId;
        RecipientDeviceId = recipientDeviceId;
        RecipientKeyId = recipientKeyId;
        State = state;
        StateVersion = stateVersion;
        Envelope = envelope;
    }
}

// Recipient inbox page matching OpenAPI InboxPage schema.
public sealed record InboxPageProjection(IReadOnlyList<InboxItemProjection> Items, string? NextCursor);

public sealed record EnvelopeValidationResult(EnvelopeValidationError Error, ValidatedMessageSubmission? Submission = null)
{
    public bool IsValid => Error == EnvelopeValidationError.None && Submission is not null;

    public int? ProblemStatusCode => Error switch
    {
        EnvelopeValidationError.None => null,
        EnvelopeValidationError.BodyTooLarge or EnvelopeValidationError.CiphertextTooLarge => 413,
        _ => 400
    };

    public static EnvelopeValidationResult Success(ValidatedMessageSubmission submission) => new(EnvelopeValidationError.None, submission);
    public static EnvelopeValidationResult Failure(EnvelopeValidationError error) =>
        error == EnvelopeValidationError.None ? throw new ArgumentOutOfRangeException(nameof(error)) : new(error);
}
