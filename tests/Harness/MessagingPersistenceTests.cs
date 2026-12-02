using System.Formats.Cbor;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AMDN.Identity.Authentication;
using AMDN.Identity.Membership;
using AMDN.Infrastructure.Identity;
using AMDN.Infrastructure.Messaging;
using AMDN.Messaging.Envelopes;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F2.3 real PostgreSQL persistence and transactional outbox verification.
// Migration-owner setup writes are synthetic test seeding, NOT deployed HTTP
// routes, key-binding ceremonies, or production cryptography approval.
public sealed class MessagingPersistenceTests
{
    private const string Issuer = "https://messaging-persistence.invalid";
    private const string Rp = "messaging-persistence.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private const string AlternateProfile = "amdn-alt-candidate/1";
    private static readonly EnvelopeValidationPolicy CandidatePolicy = new([CandidateProfile]);
    private static readonly EnvelopeValidationPolicy TwoProfilePolicy = new([CandidateProfile, AlternateProfile]);
    private readonly RunState _state = RunState.Load();

    private sealed record SeededMember(
        PersonalPostman Postman,
        string Subject,
        Guid DeviceId,
        Guid KeyId,
        byte[] PublicKeyBytes,
        string Address);

    private NpgsqlDataSource MessagingPool(RunState? state = null, int maxPoolSize = 1) =>
        MessagingDatabase.Pool((state ?? _state).IdentityConnection("messaging"), maxPoolSize);

    private static ClaimsPrincipal Caller(string subject, string issuer = Issuer) =>
        new(new ClaimsIdentity([new("iss", issuer), new("sub", subject)], IdentityAuthentication.Scheme));

    [Fact]
    public async Task EndToEndCrossTenantDirectoryResolveSubmitReadStatusAndPlaintextCanaryCheck()
    {
        var alice = await SeedMemberAsync("alice");
        var ann = await SeedMemberAsync("ann", alice.Postman.TenantId);
        var bob = await SeedMemberAsync("bob");
        await GrantAllMessagingActionsAsync(alice.Postman);
        await GrantAllMessagingActionsAsync(ann.Postman);
        await GrantAllMessagingActionsAsync(bob.Postman);

        await using var pool = MessagingPool();
        var store = new MessagingStore(pool);

        // Fail-closed default policy denies both directory resolution and submission without writing rows.
        var failClosedDir = await store.ResolveDirectoryAsync(Caller(alice.Subject), alice.Postman.TenantId, bob.Address, EnvelopeValidationPolicy.DefaultFailClosed);
        Assert.Equal(404, failClosedDir.StatusCode);
        Assert.Null(failClosedDir.Entry);

        var plaintextCanary = "CANARY-PLAINTEXT-NEVER-STORED-" + Guid.NewGuid().ToString("N");
        var plaintextBytes = Encoding.UTF8.GetBytes(plaintextCanary);
        var aeadKey = RandomNumberGenerator.GetBytes(32);
        var sealedCiphertext = SealWithAesGcm(aeadKey, plaintextBytes);
        var clientMessageId = Guid.NewGuid();
        var conversationId = Guid.NewGuid();
        var body = BuildSubmissionBody(clientMessageId, conversationId, bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, sealedCiphertext);
        var idempotencyKey = "msg-send-" + Guid.NewGuid().ToString("N");

        var failClosedSubmit = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, idempotencyKey, body, EnvelopeValidationPolicy.DefaultFailClosed);
        Assert.Equal(400, failClosedSubmit.StatusCode);
        Assert.Equal(EnvelopeValidationError.UnapprovedEncryptionProfile, failClosedSubmit.ValidationError);
        Assert.Equal(0L, await EnvelopeCountByClientMessageAsync(alice.Postman.TenantId, clientMessageId));

        // Submitting an illicit plaintext field carrying the canary is rejected before persistence with zero rows written.
        var illicitClientMessageId = Guid.NewGuid();
        var illicitBody = BuildIllicitPlaintextSubmissionBody(illicitClientMessageId, conversationId, bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, sealedCiphertext, plaintextCanary);
        var illicitSubmit = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "msg-illicit-" + Guid.NewGuid().ToString("N"), illicitBody, CandidatePolicy);
        Assert.Equal(400, illicitSubmit.StatusCode);
        Assert.Equal(EnvelopeValidationError.InvalidStructure, illicitSubmit.ValidationError);
        Assert.Equal(0L, await EnvelopeCountByClientMessageAsync(alice.Postman.TenantId, illicitClientMessageId));

        // Explicit opt-in policy resolves Bob's directory entry across tenants.
        var resolved = await store.ResolveDirectoryAsync(Caller(alice.Subject), alice.Postman.TenantId, bob.Address, CandidatePolicy);
        Assert.Equal(200, resolved.StatusCode);
        Assert.NotNull(resolved.Entry);
        Assert.Equal(bob.Address, resolved.Entry.Address);
        Assert.Equal(bob.Postman.TenantId, resolved.Entry.TenantId);
        Assert.Equal(bob.Postman.UserId, resolved.Entry.UserId);
        Assert.Equal(bob.Postman.PostmanId, resolved.Entry.PostmanId);
        Assert.Equal(bob.DeviceId, resolved.Entry.DeviceId);
        Assert.Equal(bob.KeyId, resolved.Entry.KeyId);
        Assert.Equal(1L, resolved.Entry.IdentityVersion);
        Assert.Equal(CandidateProfile, resolved.Entry.EncryptionProfile);
        Assert.Equal(MessageSubmissionParser.EncodeBase64Url(bob.PublicKeyBytes), resolved.Entry.PublicKeyPackage);

        // Submit encrypted envelope from Alice (Tenant A) to Bob (Tenant B).
        var submitted = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, idempotencyKey, body, CandidatePolicy);
        Assert.Equal(202, submitted.StatusCode);
        Assert.False(submitted.Replayed);
        Assert.NotNull(submitted.Accepted);
        var envelopeId = submitted.Accepted.EnvelopeId;
        Assert.NotEqual(Guid.Empty, envelopeId);
        Assert.Equal("ACCEPTED", submitted.Accepted.State);

        // Verify atomic persistence across envelopes, delivery_events, outbox_events and message_commands.
        await using (var owner = await OwnerAsync())
        {
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE tenant_id=@t AND envelope_id=@e", ("t", alice.Postman.TenantId), ("e", envelopeId)));
            Assert.Equal(1L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.delivery_events
                WHERE tenant_id=@t AND envelope_id=@e AND state_version=1 AND from_state IS NULL AND to_state='ACCEPTED' AND reason='none'
                """, ("t", alice.Postman.TenantId), ("e", envelopeId)));
            Assert.Equal(1L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.outbox_events
                WHERE tenant_id=@t AND sender_user_id=@u AND envelope_id=@e AND event_type='envelope.accepted'
                  AND aggregate_version=1 AND recipient_tenant_id=@rt AND recipient_user_id=@ru
                  AND recipient_device_id=@rd AND recipient_key_id=@rk AND status='pending' AND attempts=0 AND published_at IS NULL
                """, ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId), ("e", envelopeId),
                ("rt", bob.Postman.TenantId), ("ru", bob.Postman.UserId), ("rd", bob.DeviceId), ("rk", bob.KeyId)));
            Assert.Equal(1L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.message_commands
                WHERE tenant_id=@t AND user_id=@u AND operation='message.send' AND idempotency_key=@k AND envelope_id=@e
                """, ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId), ("k", idempotencyKey), ("e", envelopeId)));

            // Verify stored ciphertext and server-derived digest match submitted opaque bytes,
            // plaintext canary is absent across stored rows, and client AEAD decryption recovers the canary.
            var storedCiphertext = (byte[])(await SqlAsync(owner, "SELECT ciphertext FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", envelopeId)))!;
            var storedSha256 = (byte[])(await SqlAsync(owner, "SELECT ciphertext_sha256 FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", envelopeId)))!;
            Assert.Equal(sealedCiphertext, storedCiphertext);
            Assert.Equal(SHA256.HashData(sealedCiphertext), storedSha256);
            Assert.Equal(plaintextCanary, Encoding.UTF8.GetString(OpenWithAesGcm(aeadKey, storedCiphertext)));

            // Outbox schema must never contain ciphertext columns.
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM information_schema.columns
                WHERE table_schema='amdn_messaging' AND table_name='outbox_events'
                  AND column_name IN ('ciphertext','ciphertext_sha256','payload','body','plaintext')
                """));

            // Plaintext canary must not appear anywhere in stored messaging rows.
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.envelopes e
                WHERE e.tenant_id=@t AND (position(@canary IN e::text)>0 OR position(convert_to(@canary,'UTF8') IN e.ciphertext)>0)
                """, ("t", alice.Postman.TenantId), ("canary", plaintextCanary)));
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.outbox_events o
                WHERE o.tenant_id=@t AND position(@canary IN o::text)>0
                """, ("t", alice.Postman.TenantId), ("canary", plaintextCanary)));
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.delivery_events d
                WHERE d.tenant_id=@t AND position(@canary IN d::text)>0
                """, ("t", alice.Postman.TenantId), ("canary", plaintextCanary)));
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.message_commands c
                WHERE c.tenant_id=@t AND position(@canary IN c::text)>0
                """, ("t", alice.Postman.TenantId), ("canary", plaintextCanary)));
        }

        // Sender reads status -> 200 OK; same-tenant peer and foreign recipient -> 404.
        var status = await store.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId);
        Assert.Equal(200, status.StatusCode);
        Assert.NotNull(status.Status);
        Assert.Equal(envelopeId, status.Status.EnvelopeId);
        Assert.Equal(DeliveryState.Accepted, status.Status.State);
        Assert.Equal(1L, status.Status.StateVersion);
        Assert.False(status.Status.Delivered);
        Assert.Equal(DeliveryFailureReason.None, status.Status.Reason);
        Assert.Equal(submitted.Accepted.AcceptedAt, status.Status.AcceptedAt);
        Assert.Equal(status.Status.AcceptedAt, status.Status.UpdatedAt);

        Assert.Equal(404, (await store.ReadStatusAsync(Caller(ann.Subject), alice.Postman.TenantId, envelopeId)).StatusCode);
        Assert.Equal(404, (await store.ReadStatusAsync(Caller(bob.Subject), bob.Postman.TenantId, envelopeId)).StatusCode);
        Assert.Equal(404, (await store.ReadStatusAsync(Caller(bob.Subject), alice.Postman.TenantId, envelopeId)).StatusCode);
    }

    [Fact]
    public async Task IdempotencyReplayAndConflictEnforceExactBytesAndClientMessageUniqueness()
    {
        var alice = await SeedMemberAsync("alice-idem");
        var bob = await SeedMemberAsync("bob-idem");
        await GrantAllMessagingActionsAsync(alice.Postman);

        await using var pool = MessagingPool();
        var store = new MessagingStore(pool);

        var clientMessageId = Guid.NewGuid();
        var conversationId = Guid.NewGuid();
        var ciphertext = RandomNumberGenerator.GetBytes(64);
        var body = BuildSubmissionBody(clientMessageId, conversationId, bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, ciphertext);
        var key1 = "idem-key-1-" + Guid.NewGuid().ToString("N");

        var first = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, key1, body, CandidatePolicy);
        Assert.Equal(202, first.StatusCode);
        Assert.False(first.Replayed);
        Assert.NotNull(first.Accepted);

        // Exact-byte retry returns the original receipt without duplicating envelope or outbox rows.
        var replay = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, key1, body, CandidatePolicy);
        Assert.Equal(202, replay.StatusCode);
        Assert.True(replay.Replayed);
        Assert.NotNull(replay.Accepted);
        Assert.Equal(first.Accepted.EnvelopeId, replay.Accepted.EnvelopeId);
        Assert.Equal(first.Accepted.AcceptedAt, replay.Accepted.AcceptedAt);

        // Same key with whitespace-modified raw JSON bytes -> 409 conflict.
        var whitespaceModified = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body) + " ");
        var digestConflict = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, key1, whitespaceModified, CandidatePolicy);
        Assert.Equal(409, digestConflict.StatusCode);
        Assert.Null(digestConflict.Accepted);

        // Different key reusing the same client_message_id -> 409 conflict.
        var key2 = "idem-key-2-" + Guid.NewGuid().ToString("N");
        var clientMessageConflict = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, key2, body, CandidatePolicy);
        Assert.Equal(409, clientMessageConflict.StatusCode);
        Assert.Null(clientMessageConflict.Accepted);

        await using var owner = await OwnerAsync();
        Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE tenant_id=@t AND sender_user_id=@u", ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId)));
        Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.outbox_events WHERE tenant_id=@t AND sender_user_id=@u", ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId)));
    }

    [Fact]
    public async Task OutboxFailureRollsBackEntireSubmissionAtomically()
    {
        var alice = await SeedMemberAsync("alice-atomic");
        var bob = await SeedMemberAsync("bob-atomic");
        await GrantAllMessagingActionsAsync(alice.Postman);

        var clientMessageId = Guid.NewGuid();
        var body = BuildSubmissionBody(clientMessageId, Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(48));
        var idempotencyKey = "atomic-key-" + Guid.NewGuid().ToString("N");
        var triggerName = "fail_outbox_" + Guid.NewGuid().ToString("N");
        var functionName = "amdn_messaging." + triggerName;

        await using var pool = MessagingPool();
        var store = new MessagingStore(pool);

        await using (var owner = await OwnerAsync())
        {
            await SqlAsync(owner, $"""
                CREATE FUNCTION {functionName}() RETURNS trigger LANGUAGE plpgsql AS $f$
                BEGIN
                  RAISE EXCEPTION 'Simulated outbox persistence failure' USING ERRCODE='P0001';
                END $f$;
                REVOKE ALL ON FUNCTION {functionName}() FROM PUBLIC;
                CREATE TRIGGER {triggerName} BEFORE INSERT ON amdn_messaging.outbox_events
                  FOR EACH ROW EXECUTE FUNCTION {functionName}();
                """);
        }

        try
        {
            var ex = await Assert.ThrowsAsync<PostgresException>(() =>
                store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, idempotencyKey, body, CandidatePolicy));
            Assert.Equal("P0001", ex.SqlState);

            // Zero rows may persist across all four tables when outbox insert fails.
            await using var owner = await OwnerAsync();
            Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE tenant_id=@t AND client_message_id=@c", ("t", alice.Postman.TenantId), ("c", clientMessageId)));
            Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.delivery_events WHERE tenant_id=@t", ("t", alice.Postman.TenantId)));
            Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.outbox_events WHERE tenant_id=@t", ("t", alice.Postman.TenantId)));
            Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.message_commands WHERE tenant_id=@t AND idempotency_key=@k", ("t", alice.Postman.TenantId), ("k", idempotencyKey)));
        }
        finally
        {
            await using var owner = await OwnerAsync();
            await SqlAsync(owner, $"DROP TRIGGER IF EXISTS {triggerName} ON amdn_messaging.outbox_events");
            await SqlAsync(owner, $"DROP FUNCTION IF EXISTS {functionName}()");
        }

        // Retrying after fault clears commits cleanly.
        var retry = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, idempotencyKey, body, CandidatePolicy);
        Assert.Equal(202, retry.StatusCode);
        Assert.False(retry.Replayed);
        Assert.NotNull(retry.Accepted);
        Assert.Equal(1L, await EnvelopeCountByClientMessageAsync(alice.Postman.TenantId, clientMessageId));
    }

    [Fact]
    public async Task RecipientPolicySnapshotMismatchAndRevocationAreEnforced()
    {
        var alice = await SeedMemberAsync("alice-rec");
        var bob = await SeedMemberAsync("bob-rec");
        await GrantAllMessagingActionsAsync(alice.Postman);

        await using var pool = MessagingPool();
        var store = new MessagingStore(pool);

        // Unknown address -> 404 on directory and submission.
        var unknownAddress = $"missing.{Guid.NewGuid():N}@tenant-b.example";
        Assert.Equal(404, (await store.ResolveDirectoryAsync(Caller(alice.Subject), alice.Postman.TenantId, unknownAddress, CandidatePolicy)).StatusCode);
        var unknownBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), unknownAddress, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(404, (await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "unknown-rec-" + Guid.NewGuid().ToString("N"), unknownBody, CandidatePolicy)).StatusCode);

        // Disabled receive policy collapses to 404 on both directory and submission (anti-enumeration).
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.postmen SET receive_enabled=false WHERE tenant_id=@t AND postman_id=@p", ("t", bob.Postman.TenantId), ("p", bob.Postman.PostmanId));
        Assert.Equal(404, (await store.ResolveDirectoryAsync(Caller(alice.Subject), alice.Postman.TenantId, bob.Address, CandidatePolicy)).StatusCode);
        var disabledBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(404, (await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "disabled-rec-" + Guid.NewGuid().ToString("N"), disabledBody, CandidatePolicy)).StatusCode);
        var disabledProbeBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, Guid.NewGuid(), Guid.NewGuid(), CandidateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(404, (await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "disabled-probe-" + Guid.NewGuid().ToString("N"), disabledProbeBody, CandidatePolicy)).StatusCode);

        // Re-enable receiving and verify expected snapshot mismatches return 409 with zero rows.
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.postmen SET receive_enabled=true WHERE tenant_id=@t AND postman_id=@p", ("t", bob.Postman.TenantId), ("p", bob.Postman.PostmanId));

        var wrongDeviceBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, Guid.NewGuid(), bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(409, (await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "wrong-dev-" + Guid.NewGuid().ToString("N"), wrongDeviceBody, CandidatePolicy)).StatusCode);

        var wrongKeyBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, Guid.NewGuid(), CandidateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(409, (await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "wrong-key-" + Guid.NewGuid().ToString("N"), wrongKeyBody, CandidatePolicy)).StatusCode);

        var wrongProfileBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, AlternateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(409, (await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "wrong-prof-" + Guid.NewGuid().ToString("N"), wrongProfileBody, TwoProfilePolicy)).StatusCode);

        // Revoking recipient device cascades key revocation and makes directory + submit return 404.
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.devices SET status='revoked' WHERE tenant_id=@t AND device_id=@d", ("t", bob.Postman.TenantId), ("d", bob.DeviceId));
        Assert.Equal(404, (await store.ResolveDirectoryAsync(Caller(alice.Subject), alice.Postman.TenantId, bob.Address, CandidatePolicy)).StatusCode);
        var revokedRecBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(404, (await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "revoked-rec-" + Guid.NewGuid().ToString("N"), revokedRecBody, CandidatePolicy)).StatusCode);

        await using (var owner = await OwnerAsync())
            Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE tenant_id=@t AND sender_user_id=@u", ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId)));
    }

    [Fact]
    public async Task SenderAuthorizationGrantsDeviceKeyAndMembershipRevocationFailClosed()
    {
        var sender = await SeedMemberAsync("alice-auth");
        var bob = await SeedMemberAsync("bob-auth");

        await using var pool = MessagingPool();
        var store = new MessagingStore(pool);

        var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        var key = "auth-send-" + Guid.NewGuid().ToString("N");

        // Unauthenticated principal and malformed idempotency key fail closed before DB.
        var unauthenticated = new ClaimsPrincipal(new ClaimsIdentity());
        Assert.Equal(401, (await store.SubmitAsync(unauthenticated, sender.Postman.TenantId, key, body, CandidatePolicy)).StatusCode);
        Assert.Equal(401, (await store.ReadStatusAsync(unauthenticated, sender.Postman.TenantId, Guid.NewGuid())).StatusCode);
        Assert.Equal(401, (await store.ResolveDirectoryAsync(unauthenticated, sender.Postman.TenantId, bob.Address, CandidatePolicy)).StatusCode);
        Assert.Equal(400, (await store.SubmitAsync(Caller(sender.Subject), sender.Postman.TenantId, "short", body, CandidatePolicy)).StatusCode);
        Assert.Equal(400, (await store.SubmitAsync(Caller(sender.Subject), sender.Postman.TenantId, "key with spaces 123456", body, CandidatePolicy)).StatusCode);

        // Missing grants -> 403 on all three operations.
        Assert.Equal(403, (await store.SubmitAsync(Caller(sender.Subject), sender.Postman.TenantId, key, body, CandidatePolicy)).StatusCode);
        Assert.Equal(403, (await store.ReadStatusAsync(Caller(sender.Subject), sender.Postman.TenantId, Guid.NewGuid())).StatusCode);
        Assert.Equal(403, (await store.ResolveDirectoryAsync(Caller(sender.Subject), sender.Postman.TenantId, bob.Address, CandidatePolicy)).StatusCode);

        // Expired grants -> 403 on all three operations.
        await GrantAllMessagingActionsAsync(sender.Postman, expiresAt: DateTimeOffset.UtcNow.AddMinutes(-5));
        Assert.Equal(403, (await store.SubmitAsync(Caller(sender.Subject), sender.Postman.TenantId, key, body, CandidatePolicy)).StatusCode);
        Assert.Equal(403, (await store.ReadStatusAsync(Caller(sender.Subject), sender.Postman.TenantId, Guid.NewGuid())).StatusCode);
        Assert.Equal(403, (await store.ResolveDirectoryAsync(Caller(sender.Subject), sender.Postman.TenantId, bob.Address, CandidatePolicy)).StatusCode);

        // Refresh grants to active and submit one message successfully.
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_messaging.messaging_grants SET expires_at=clock_timestamp()+interval '1 hour' WHERE tenant_id=@t AND user_id=@u",
                ("t", sender.Postman.TenantId), ("u", sender.Postman.UserId));

        var accepted = await store.SubmitAsync(Caller(sender.Subject), sender.Postman.TenantId, key, body, CandidatePolicy);
        Assert.Equal(202, accepted.StatusCode);
        Assert.NotNull(accepted.Accepted);
        var envelopeId = accepted.Accepted.EnvelopeId;

        // Revoking message.send grant blocks even exact-byte idempotent replay with 403.
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_messaging.messaging_grants SET status='revoked' WHERE tenant_id=@t AND user_id=@u AND action='message.send'",
                ("t", sender.Postman.TenantId), ("u", sender.Postman.UserId));
        Assert.Equal(403, (await store.SubmitAsync(Caller(sender.Subject), sender.Postman.TenantId, key, body, CandidatePolicy)).StatusCode);

        // Revoking sender's active messaging key blocks send on a separate granted sender.
        var sender2 = await SeedMemberAsync("alice-auth-2");
        await GrantAllMessagingActionsAsync(sender2.Postman);
        var body2 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        var key2 = "auth-send-2-" + Guid.NewGuid().ToString("N");
        var accepted2 = await store.SubmitAsync(Caller(sender2.Subject), sender2.Postman.TenantId, key2, body2, CandidatePolicy);
        Assert.Equal(202, accepted2.StatusCode);
        Assert.NotNull(accepted2.Accepted);

        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.identity_key_records SET status='revoked' WHERE tenant_id=@t AND key_id=@k",
                ("t", sender2.Postman.TenantId), ("k", sender2.KeyId));
        var body2Next = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(403, (await store.SubmitAsync(Caller(sender2.Subject), sender2.Postman.TenantId, "auth-send-2b-" + Guid.NewGuid().ToString("N"), body2Next, CandidatePolicy)).StatusCode);

        // Concurrent sender key revocation is serialized by FOR SHARE so submit cannot commit against a revoked key.
        var senderRace = await SeedMemberAsync("alice-race");
        await GrantAllMessagingActionsAsync(senderRace.Postman);
        var raceClientMessageId = Guid.NewGuid();
        var raceBody = BuildSubmissionBody(raceClientMessageId, Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        var raceKey = "auth-race-" + Guid.NewGuid().ToString("N");
        await using (var revokingOwner = await OwnerAsync())
        await using (var revokeTx = await revokingOwner.BeginTransactionAsync())
        {
            var revokingPid = (int)(await SqlAsync(revokingOwner, "SELECT pg_backend_pid()", revokeTx))!;
            await SqlAsync(revokingOwner, "UPDATE amdn_identity.identity_key_records SET status='revoked' WHERE tenant_id=@t AND key_id=@k",
                revokeTx, ("t", senderRace.Postman.TenantId), ("k", senderRace.KeyId));

            var submitTask = store.SubmitAsync(Caller(senderRace.Subject), senderRace.Postman.TenantId, raceKey, raceBody, CandidatePolicy);
            await using var observer = await OwnerAsync();
            var blocked = false;
            for (var wait = 0; wait < 80; wait++)
            {
                if ((long)(await SqlAsync(observer, """
                    SELECT count(*) FROM pg_locks waiter
                    JOIN pg_locks holder ON holder.locktype=waiter.locktype
                      AND holder.database IS NOT DISTINCT FROM waiter.database
                      AND holder.relation IS NOT DISTINCT FROM waiter.relation
                      AND holder.page IS NOT DISTINCT FROM waiter.page
                      AND holder.tuple IS NOT DISTINCT FROM waiter.tuple
                      AND holder.transactionid IS NOT DISTINCT FROM waiter.transactionid
                    WHERE waiter.granted=false AND holder.granted=true AND holder.pid=@blocker
                    """, ("blocker", revokingPid)))! > 0)
                {
                    blocked = true;
                    break;
                }
                await Task.Delay(25);
            }

            await revokeTx.CommitAsync();
            var raceResult = await submitTask;
            Assert.True(blocked);
            Assert.Equal(403, raceResult.StatusCode);
            Assert.Equal(0L, await EnvelopeCountByClientMessageAsync(senderRace.Postman.TenantId, raceClientMessageId));
        }

        // Revoking membership blocks submit (including replay), read status, and directory resolve with 404.
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.memberships SET status='revoked' WHERE tenant_id=@t AND user_id=@u",
                ("t", sender2.Postman.TenantId), ("u", sender2.Postman.UserId));
        Assert.Equal(404, (await store.SubmitAsync(Caller(sender2.Subject), sender2.Postman.TenantId, key2, body2, CandidatePolicy)).StatusCode);
        Assert.Equal(404, (await store.ReadStatusAsync(Caller(sender2.Subject), sender2.Postman.TenantId, accepted2.Accepted.EnvelopeId)).StatusCode);
        Assert.Equal(404, (await store.ResolveDirectoryAsync(Caller(sender2.Subject), sender2.Postman.TenantId, bob.Address, CandidatePolicy)).StatusCode);
        Assert.Equal(200, (await store.ReadStatusAsync(Caller(sender.Subject), sender.Postman.TenantId, envelopeId)).StatusCode);
    }

    [Fact]
    public async Task SizeOnePoolReuseIsolationRoleBoundariesAndTriggerImmutability()
    {
        var alice = await SeedMemberAsync("alice-pool");
        var bob = await SeedMemberAsync("bob-pool");
        await GrantAllMessagingActionsAsync(alice.Postman);
        await GrantAllMessagingActionsAsync(bob.Postman);

        // Guarded MessagingDatabase.Pool rejects every foreign login, startup options and sync open.
        foreach (var wrong in new[] { "runtime", "provisioner", "enrollment", "migrator", "dual", "delivery" })
        {
            await using var rejected = MessagingDatabase.Pool(_state.IdentityConnection(wrong), 1);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await rejected.OpenConnectionAsync(); });
        }
        Assert.Throws<ArgumentException>(() =>
            MessagingDatabase.Pool(_state.IdentityConnection("messaging") + ";Options=-c role=amdn_identity_owner", 1));
        await using (var syncCheck = MessagingPool())
            Assert.Throws<NotSupportedException>(() => { using var _ = syncCheck.OpenConnection(); });

        // Guard rejects an otherwise valid messaging login if it owns a table in amdn_messaging.
        await using (var owner = await OwnerAsync())
        await using (var login = new NpgsqlConnection(_state.IdentityConnection("messaging")))
        {
            await login.OpenAsync();
            var tableName = "pool_guard_" + Guid.NewGuid().ToString("N");
            var fullTable = "amdn_messaging." + tableName;
            try
            {
                await SqlAsync(owner, "GRANT CREATE ON SCHEMA amdn_messaging TO harness_messaging_app");
                await SqlAsync(login, $"CREATE TABLE {fullTable}(id integer)");
                await SqlAsync(owner, "REVOKE CREATE ON SCHEMA amdn_messaging FROM harness_messaging_app");
                await using var rejected = MessagingPool();
                await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await rejected.OpenConnectionAsync(); });
            }
            finally
            {
                await SqlAsync(owner, "REVOKE CREATE ON SCHEMA amdn_messaging FROM harness_messaging_app");
                await SqlAsync(owner, $"DROP TABLE IF EXISTS {fullTable}");
            }
        }

        // Size-one pool reuses the exact same backend across concurrent two-tenant operations with zero residual settings.
        await using var pool = MessagingPool(maxPoolSize: 1);
        int pid;
        await using (var initial = await pool.OpenConnectionAsync())
            pid = (int)(await SqlAsync(initial, "SELECT pg_backend_pid()"))!;

        var store = new MessagingStore(pool);
        var tasks = new List<Task>();
        for (var i = 0; i < 4; i++)
        {
            tasks.Add(Task.Run(async () =>
            {
                var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(40));
                var res = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "pool-a-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy);
                Assert.Equal(202, res.StatusCode);
                Assert.Equal(200, (await store.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, res.Accepted!.EnvelopeId)).StatusCode);
                Assert.Equal(404, (await store.ReadStatusAsync(Caller(bob.Subject), bob.Postman.TenantId, res.Accepted.EnvelopeId)).StatusCode);
            }));
            tasks.Add(Task.Run(async () =>
            {
                var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), alice.Address, alice.DeviceId, alice.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(40));
                var res = await store.SubmitAsync(Caller(bob.Subject), bob.Postman.TenantId, "pool-b-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy);
                Assert.Equal(202, res.StatusCode);
                Assert.Equal(200, (await store.ResolveDirectoryAsync(Caller(bob.Subject), bob.Postman.TenantId, alice.Address, CandidatePolicy)).StatusCode);
            }));
        }
        await Task.WhenAll(tasks);

        await using (var clean = await pool.OpenConnectionAsync())
        {
            Assert.Equal(pid, await SqlAsync(clean, "SELECT pg_backend_pid()"));
            foreach (var setting in new[] { "amdn.tenant_id", "amdn.user_id", "amdn.issuer", "amdn.subject" })
                Assert.Equal("", await SqlAsync(clean, "SELECT coalesce(current_setting(@name,true),'')", ("name", setting)));
        }

        // Direct table/helper access is denied to harness_messaging_app.
        await using (var app = new NpgsqlConnection(_state.IdentityConnection("messaging")))
        {
            await app.OpenAsync();
            foreach (var sql in new[]
            {
                "SELECT * FROM amdn_messaging.messaging_grants",
                "SELECT * FROM amdn_messaging.envelopes",
                "SELECT * FROM amdn_messaging.delivery_events",
                "SELECT * FROM amdn_messaging.outbox_events",
                "SELECT * FROM amdn_messaging.message_commands",
                "SELECT * FROM amdn_messaging.messaging_context(gen_random_uuid(),'https://x.invalid','x')",
                "SELECT * FROM amdn_messaging.lock_sender_key(gen_random_uuid(),gen_random_uuid())",
                "SELECT * FROM amdn_messaging.resolve_recipient_snapshot('alice@tenant.example')",
                "SELECT * FROM amdn_identity.tenants",
                "SELECT * FROM amdn_identity.identity_key_records",
                "SELECT amdn_enrollment.authorize(NULL)"
            })
                await AssertInsufficientPrivilegeAsync(app, sql);

            // Direct submit_message calls with NULL envelope_version or content_type return invalid_request cleanly.
            foreach (var (ver, ct) in new (object ver, object ct)[] { (DBNull.Value, EnvelopeValidationPolicy.ContentType), (EnvelopeValidationPolicy.EnvelopeVersion, DBNull.Value) })
            {
                var raw = (string)(await SqlAsync(app, """
                    SELECT amdn_messaging.submit_message(
                      @t,@iss,@sub,@k,@d,@cm,@cv,@addr,@ed,@ek,@ver,@ct,@prof,@cipher,@ca,@ea)::text
                    """,
                    ("t", alice.Postman.TenantId), ("iss", Issuer), ("sub", alice.Subject),
                    ("k", "null-guard-key-" + Guid.NewGuid().ToString("N")), ("d", RandomNumberGenerator.GetBytes(32)),
                    ("cm", Guid.NewGuid()), ("cv", Guid.NewGuid()),
                    ("addr", bob.Address), ("ed", bob.DeviceId), ("ek", bob.KeyId),
                    ("ver", ver), ("ct", ct), ("prof", CandidateProfile),
                    ("cipher", RandomNumberGenerator.GetBytes(16)),
                    ("ca", DateTimeOffset.UtcNow), ("ea", DateTimeOffset.UtcNow.AddHours(1))))!;
                using var doc = JsonDocument.Parse(raw);
                Assert.Equal("invalid_request", doc.RootElement.GetProperty("outcome").GetString());
            }
        }

        // All 8 amdn_messaging tables have ENABLE + FORCE RLS, executor has zero amdn_identity table privileges,
        // and state-transition / retention / immutability triggers hold.
        await using (var owner = await OwnerAsync())
        {
            Assert.Equal(8L, await SqlAsync(owner, """
                SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='amdn_messaging' AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity
                """));
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='amdn_messaging' AND c.relkind='r' AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
                """));
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='amdn_identity' AND c.relkind IN ('r','p','v','m','f')
                  AND (has_table_privilege('amdn_messaging_executor',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                    OR has_any_column_privilege('amdn_messaging_executor',c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
                """));

            var sampleEnvelopeId = (Guid)(await SqlAsync(owner, "SELECT envelope_id FROM amdn_messaging.envelopes WHERE tenant_id=@t LIMIT 1", ("t", alice.Postman.TenantId)))!;
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET ciphertext=decode('00','hex') WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='QUEUED', state_version=3 WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='ACCEPTED', state_version=2 WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='DEVICE_ACKED', state_version=2 WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason) VALUES(@t,@e,2,NULL,'QUEUED','none')",
                ("t", alice.Postman.TenantId), ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason) VALUES(@t,@e,2,'ACCEPTED','DEVICE_ACKED','none')",
                ("t", alice.Postman.TenantId), ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason) VALUES(@t,@e,2,'INBOX_STORED','FAILED','policy_denied')",
                ("t", alice.Postman.TenantId), ("e", sampleEnvelopeId));

            // Walk permitted delivery state transitions and verify regressions, post-inbox failure and terminal mutations are rejected.
            await SqlAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='QUEUED', state_version=2, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await SqlAsync(owner, "INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason) VALUES(@t,@e,2,'ACCEPTED','QUEUED','none')",
                ("t", alice.Postman.TenantId), ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='ACCEPTED', state_version=3, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='DEVICE_ACKED', state_version=3, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));

            await SqlAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='INBOX_STORED', state_version=3, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await SqlAsync(owner, "INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason) VALUES(@t,@e,3,'QUEUED','INBOX_STORED','none')",
                ("t", alice.Postman.TenantId), ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='QUEUED', state_version=4, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='FAILED', failure_reason='policy_denied', state_version=4, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));

            await SqlAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='DEVICE_ACKED', state_version=4, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await SqlAsync(owner, "INSERT INTO amdn_messaging.delivery_events(tenant_id,envelope_id,state_version,from_state,to_state,reason) VALUES(@t,@e,4,'INBOX_STORED','DEVICE_ACKED','none')",
                ("t", alice.Postman.TenantId), ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.envelopes SET current_state='EXPIRED', failure_reason='expired', state_version=5, updated_at=clock_timestamp() WHERE envelope_id=@e", ("e", sampleEnvelopeId));

            // Revoked grants reject any mutation, including expires_at and version.
            await SqlAsync(owner, "UPDATE amdn_messaging.messaging_grants SET status='revoked' WHERE tenant_id=@t AND user_id=@u AND action='directory.resolve'",
                ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.messaging_grants SET status='active' WHERE tenant_id=@t AND user_id=@u AND action='directory.resolve'",
                ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.messaging_grants SET expires_at=clock_timestamp()+interval '2 hours' WHERE tenant_id=@t AND user_id=@u AND action='directory.resolve'",
                ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.messaging_grants SET version=version+1 WHERE tenant_id=@t AND user_id=@u AND action='directory.resolve'",
                ("t", alice.Postman.TenantId), ("u", alice.Postman.UserId));

            await AssertCheckViolationAsync(owner, "DELETE FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertSqlStateAsync(owner, "TRUNCATE amdn_messaging.envelopes", "0A000");
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.envelopes CASCADE");
            await AssertCheckViolationAsync(owner, "DELETE FROM amdn_messaging.delivery_events WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.delivery_events");
            await AssertCheckViolationAsync(owner, "DELETE FROM amdn_messaging.outbox_events WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.outbox_events");
            await AssertCheckViolationAsync(owner, "DELETE FROM amdn_messaging.message_commands WHERE envelope_id=@e", ("e", sampleEnvelopeId));
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.message_commands");
            await AssertCheckViolationAsync(owner, "DELETE FROM amdn_messaging.messaging_grants WHERE tenant_id=@t", ("t", alice.Postman.TenantId));
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.messaging_grants");
        }
    }

    [Fact]
    public async Task AcceptedEnvelopeAndOutboxSurviveDatabaseRestart()
    {
        var alice = await SeedMemberAsync("alice-dur");
        var bob = await SeedMemberAsync("bob-dur");
        await GrantAllMessagingActionsAsync(alice.Postman);

        var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(64));
        var idempotencyKey = "durable-send-" + Guid.NewGuid().ToString("N");

        AcceptedEnvelope accepted;
        await using (var pool = MessagingPool())
        {
            var res = await new MessagingStore(pool).SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, idempotencyKey, body, CandidatePolicy);
            Assert.Equal(202, res.StatusCode);
            accepted = res.Accepted!;
        }

        var restarted = await _state.CrashAndRestart(_state.PostgresContainer);
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await using var pool = MessagingPool(restarted);
                var store = new MessagingStore(pool);

                var status = await store.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, accepted.EnvelopeId);
                Assert.Equal(200, status.StatusCode);
                Assert.Equal(DeliveryState.Accepted, status.Status!.State);
                Assert.Equal(1L, status.Status.StateVersion);

                var replay = await store.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, idempotencyKey, body, CandidatePolicy);
                Assert.Equal(202, replay.StatusCode);
                Assert.True(replay.Replayed);
                Assert.Equal(accepted.EnvelopeId, replay.Accepted!.EnvelopeId);

                await using var owner = await OwnerAsync(restarted);
                Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.outbox_events WHERE envelope_id=@e AND status='pending'", ("e", accepted.EnvelopeId)));
                break;
            }
            catch (NpgsqlException) when (attempt < 30)
            {
                await Task.Delay(200);
            }
        }
    }

    private async Task<SeededMember> SeedMemberAsync(string label, Guid? tenantId = null)
    {
        await using var provisioning = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(provisioning);
        var subject = $"{label}-{Guid.NewGuid():N}";
        var postman = await provisioner.EnsureMemberAsync(tenantId ?? await provisioner.CreateTenantAsync(), Issuer, subject);

        var publicKeyBytes = RandomNumberGenerator.GetBytes(64);
        var address = $"{label}.{Guid.NewGuid():N}@tenant.example";

        await using var owner = await OwnerAsync();
        await SqlAsync(owner, """
            INSERT INTO amdn_identity.device_subjects(tenant_id,user_id,rp_id,user_handle)
            VALUES(@t,@u,@rp,@handle) ON CONFLICT DO NOTHING
            """, ("t", postman.TenantId), ("u", postman.UserId), ("rp", Rp), ("handle", RandomNumberGenerator.GetBytes(32)));

        var deviceId = (Guid)(await SqlAsync(owner, """
            INSERT INTO amdn_identity.devices(tenant_id,user_id,rp_id,configuration_version,credential_id,public_key_cose,backup_eligible,backup_state,sign_count)
            VALUES(@t,@u,@rp,1,@cred,@pub,false,false,0) RETURNING device_id
            """, ("t", postman.TenantId), ("u", postman.UserId), ("rp", Rp),
            ("cred", RandomNumberGenerator.GetBytes(32)), ("pub", PublicCoseKey())))!;

        await SqlAsync(owner, "UPDATE amdn_identity.devices SET status='credential_active' WHERE tenant_id=@t AND device_id=@d",
            ("t", postman.TenantId), ("d", deviceId));

        var keyId = (Guid)(await SqlAsync(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@t,@u,@d,@p,@bytes) RETURNING key_id
            """, ("t", postman.TenantId), ("u", postman.UserId), ("d", deviceId),
            ("p", CandidateProfile), ("bytes", publicKeyBytes)))!;

        await SqlAsync(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@t,@u,@p,@a)
            """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", address));

        return new SeededMember(postman, subject, deviceId, keyId, publicKeyBytes, address);
    }

    private async Task GrantAllMessagingActionsAsync(PersonalPostman postman, DateTimeOffset? expiresAt = null)
    {
        var expiry = (expiresAt ?? DateTimeOffset.UtcNow.AddHours(1)).ToUniversalTime();
        await using var owner = await OwnerAsync();
        foreach (var action in new[] { "message.send", "message.status", "directory.resolve" })
        {
            await SqlAsync(owner, """
                INSERT INTO amdn_messaging.messaging_grants(tenant_id,user_id,postman_id,action,status,expires_at)
                VALUES(@t,@u,@p,@a,'active',@exp)
                """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", action), ("exp", expiry));
        }
    }

    private async Task<long> EnvelopeCountByClientMessageAsync(Guid tenantId, Guid clientMessageId)
    {
        await using var owner = await OwnerAsync();
        return (long)(await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE tenant_id=@t AND client_message_id=@c",
            ("t", tenantId), ("c", clientMessageId)))!;
    }

    private static byte[] BuildSubmissionBody(
        Guid clientMessageId,
        Guid conversationId,
        string recipientAddress,
        Guid expectedDeviceId,
        Guid expectedKeyId,
        string encryptionProfile,
        byte[] ciphertextBytes)
    {
        var now = DateTimeOffset.UtcNow;
        var payload = new
        {
            version = EnvelopeValidationPolicy.EnvelopeVersion,
            client_message_id = clientMessageId.ToString("D"),
            conversation_id = conversationId.ToString("D"),
            recipient = new
            {
                address = recipientAddress,
                expected_device_id = expectedDeviceId.ToString("D"),
                expected_key_id = expectedKeyId.ToString("D")
            },
            created_at = now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            expires_at = now.AddHours(1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            payload = new
            {
                content_type = EnvelopeValidationPolicy.ContentType,
                encryption_profile = encryptionProfile,
                ciphertext = MessageSubmissionParser.EncodeBase64Url(ciphertextBytes)
            }
        };
        return JsonSerializer.SerializeToUtf8Bytes(payload);
    }

    private static byte[] BuildIllicitPlaintextSubmissionBody(
        Guid clientMessageId,
        Guid conversationId,
        string recipientAddress,
        Guid expectedDeviceId,
        Guid expectedKeyId,
        string encryptionProfile,
        byte[] ciphertextBytes,
        string plaintext)
    {
        var now = DateTimeOffset.UtcNow;
        var payload = new
        {
            version = EnvelopeValidationPolicy.EnvelopeVersion,
            client_message_id = clientMessageId.ToString("D"),
            conversation_id = conversationId.ToString("D"),
            recipient = new
            {
                address = recipientAddress,
                expected_device_id = expectedDeviceId.ToString("D"),
                expected_key_id = expectedKeyId.ToString("D")
            },
            created_at = now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            expires_at = now.AddHours(1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            payload = new
            {
                content_type = EnvelopeValidationPolicy.ContentType,
                encryption_profile = encryptionProfile,
                ciphertext = MessageSubmissionParser.EncodeBase64Url(ciphertextBytes)
            },
            plaintext
        };
        return JsonSerializer.SerializeToUtf8Bytes(payload);
    }

    private static byte[] SealWithAesGcm(byte[] key, byte[] plaintext)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var ciphertext = new byte[plaintext.Length];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        var sealedBytes = new byte[nonce.Length + tag.Length + ciphertext.Length];
        nonce.CopyTo(sealedBytes, 0);
        tag.CopyTo(sealedBytes, nonce.Length);
        ciphertext.CopyTo(sealedBytes, nonce.Length + tag.Length);
        return sealedBytes;
    }

    private static byte[] OpenWithAesGcm(byte[] key, byte[] sealedBytes)
    {
        var nonce = sealedBytes.AsSpan(0, 12);
        var tag = sealedBytes.AsSpan(12, 16);
        var ciphertext = sealedBytes.AsSpan(28);
        var plaintext = new byte[ciphertext.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);
        return plaintext;
    }

    private async Task<NpgsqlConnection> OwnerAsync(RunState? state = null)
    {
        var connection = new NpgsqlConnection((state ?? _state).IdentityConnection("migrator"));
        await connection.OpenAsync();
        await SqlAsync(connection, "SET ROLE amdn_identity_owner");
        return connection;
    }

    private static async Task<object?> SqlAsync(NpgsqlConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return await command.ExecuteScalarAsync();
    }

    private static async Task<object?> SqlAsync(NpgsqlConnection connection, string sql, NpgsqlTransaction transaction, params (string Name, object Value)[] parameters)
    {
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return await command.ExecuteScalarAsync();
    }

    private static async Task AssertInsufficientPrivilegeAsync(NpgsqlConnection connection, string sql)
    {
        var exception = await Assert.ThrowsAsync<PostgresException>(() => SqlAsync(connection, sql));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, exception.SqlState);
    }

    private static byte[] PublicCoseKey()
    {
        var writer = new CborWriter();
        writer.WriteStartMap(5);
        writer.WriteInt32(1); writer.WriteInt32(2);
        writer.WriteInt32(3); writer.WriteInt32(-7);
        writer.WriteInt32(-1); writer.WriteInt32(1);
        writer.WriteInt32(-2); writer.WriteByteString(RandomNumberGenerator.GetBytes(32));
        writer.WriteInt32(-3); writer.WriteByteString(RandomNumberGenerator.GetBytes(32));
        writer.WriteEndMap();
        return writer.Encode();
    }

    private static async Task AssertCheckViolationAsync(NpgsqlConnection connection, string sql, params (string Name, object Value)[] parameters) =>
        await AssertSqlStateAsync(connection, sql, PostgresErrorCodes.CheckViolation, parameters);

    private static async Task AssertSqlStateAsync(NpgsqlConnection connection, string sql, string expectedState, params (string Name, object Value)[] parameters)
    {
        var exception = await Assert.ThrowsAsync<PostgresException>(() => SqlAsync(connection, sql, parameters));
        Assert.Equal(expectedState, exception.SqlState);
    }
}
