using System.Formats.Cbor;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using AMDN.Identity.Authentication;
using AMDN.Identity.Membership;
using AMDN.Infrastructure.Identity;
using AMDN.Infrastructure.Messaging;
using AMDN.Messaging.Envelopes;
using AMDN.Workers;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F3.3 device acknowledgment, post-lock expiry race handling and expiry sweep worker tests
// against real PostgreSQL 18 (and JetStream host wiring). Gateway inbox/ack HTTP routes remain F3.4.
public sealed class DeliveryAckAndExpiryTests
{
    private const string Issuer = "https://delivery-ack.invalid";
    private const string Rp = "delivery-ack.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private static readonly EnvelopeValidationPolicy CandidatePolicy = new([CandidateProfile]);
    private readonly RunState _state = RunState.Load();

    private sealed record SeededMember(
        PersonalPostman Postman,
        string Subject,
        Guid DeviceId,
        Guid KeyId,
        string Address);

    private NpgsqlDataSource MessagingPool() => MessagingDatabase.Pool(_state.IdentityConnection("messaging"), 2);
    private NpgsqlDataSource DeliveryPool() => DeliveryDatabase.Pool(_state.IdentityConnection("delivery"), 2);
    private static ClaimsPrincipal Caller(string subject) =>
        new(new ClaimsIdentity([new("iss", Issuer), new("sub", subject)], IdentityAuthentication.Scheme));

    [Fact]
    public async Task AuthorizedDeviceAckTransitionsToDeviceAckedUpdatesSenderAndReplaysIdempotentlyAfterExpiry()
    {
        var alice = await SeedMemberAsync("alice-ack");
        var bob = await SeedMemberAsync("bob-ack");
        await GrantActionsAsync(alice.Postman, "message.send", "message.status", "directory.resolve");

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        // Verify F3.3 action preflight authorization for inbox.read and delivery.ack.
        Assert.Equal(403, await messaging.AuthorizeActionAsync(Caller(bob.Subject), bob.Postman.TenantId, "inbox.read"));
        Assert.Equal(403, await messaging.AuthorizeActionAsync(Caller(bob.Subject), bob.Postman.TenantId, "delivery.ack"));
        Assert.Equal(404, await messaging.AuthorizeActionAsync(Caller(alice.Subject), bob.Postman.TenantId, "delivery.ack"));

        await GrantActionsAsync(bob.Postman, "inbox.read", "delivery.ack");
        Assert.Equal(200, await messaging.AuthorizeActionAsync(Caller(bob.Subject), bob.Postman.TenantId, "inbox.read"));
        Assert.Equal(200, await messaging.AuthorizeActionAsync(Caller(bob.Subject), bob.Postman.TenantId, "delivery.ack"));

        // Submit and deliver an envelope with a short 3s expiry window.
        var (envelopeId, deliveryId, expiresAt) = await SubmitAndDeliverAsync(
            messaging, delivery, alice, bob, TimeSpan.FromSeconds(3));

        // Sender still sees INBOX_STORED (delivered: false) before device ack.
        var preAckStatus = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId);
        Assert.Equal(200, preAckStatus.StatusCode);
        Assert.Equal(DeliveryState.InboxStored, preAckStatus.Status!.State);
        Assert.False(preAckStatus.Status.Delivered);

        // Recipient active addressed device acknowledges durable sealed storage strictly before expiry.
        var ack = await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, deliveryId, bob.DeviceId);
        Assert.Equal(200, ack.StatusCode);
        Assert.False(ack.Duplicate);
        Assert.NotNull(ack.Receipt);
        Assert.Equal(deliveryId, ack.Receipt.DeliveryId);
        Assert.Equal(bob.DeviceId, ack.Receipt.DeviceId);
        Assert.Equal(DeliveryReceiptProjection.DeviceStoredKind, ack.Receipt.ReceiptKind);

        // Sender status now reflects DEVICE_ACKED with delivered: true.
        var ackedStatus = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId);
        Assert.Equal(200, ackedStatus.StatusCode);
        Assert.Equal(DeliveryState.DeviceAcked, ackedStatus.Status!.State);
        Assert.True(ackedStatus.Status.Delivered);
        Assert.Equal(DeliveryFailureReason.None, ackedStatus.Status.Reason);

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal("DEVICE_ACKED", await SqlAsync(owner,
                "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", deliveryId)));
            Assert.Equal(2L, await SqlAsync(owner,
                "SELECT state_version FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", deliveryId)));
            Assert.Equal(1L, await SqlAsync(owner,
                "SELECT count(*) FROM amdn_messaging.delivery_events WHERE envelope_id=@e AND from_state='INBOX_STORED' AND to_state='DEVICE_ACKED' AND reason='none'",
                ("e", envelopeId)));
            Assert.Equal(1L, await SqlAsync(owner,
                "SELECT count(*) FROM amdn_messaging.delivery_receipts WHERE delivery_id=@d AND receipt_id=@r",
                ("d", deliveryId), ("r", ack.Receipt.ReceiptId)));
            await AssertCheckViolationAsync(owner,
                "UPDATE amdn_messaging.delivery_receipts SET received_at=clock_timestamp() WHERE receipt_id=@r",
                ("r", ack.Receipt.ReceiptId));
            await AssertCheckViolationAsync(owner,
                "DELETE FROM amdn_messaging.delivery_receipts WHERE receipt_id=@r",
                ("r", ack.Receipt.ReceiptId));
        }

        // Wait strictly past expires_at; expiry sweep MUST NOT touch DEVICE_ACKED, and duplicate ack returns original receipt.
        await WaitUntilAfterAsync(expiresAt);
        _ = await delivery.ExpireDueDeliveriesAsync(100);

        var postExpiryStatus = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId);
        Assert.Equal(DeliveryState.DeviceAcked, postExpiryStatus.Status!.State);
        Assert.True(postExpiryStatus.Status.Delivered);

        var replay = await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, deliveryId, bob.DeviceId);
        Assert.Equal(200, replay.StatusCode);
        Assert.True(replay.Duplicate);
        Assert.NotNull(replay.Receipt);
        Assert.Equal(ack.Receipt.ReceiptId, replay.Receipt.ReceiptId);
        Assert.Equal(ack.Receipt.ReceivedAt, replay.Receipt.ReceivedAt);
        Assert.Equal(ack.Receipt.DeviceId, replay.Receipt.DeviceId);
    }

    [Fact]
    public async Task PostLockExpiryRaceTransitionsToExpiredAndReturns409()
    {
        var alice = await SeedMemberAsync("alice-race");
        var bob = await SeedMemberAsync("bob-race");
        await GrantActionsAsync(alice.Postman, "message.send", "message.status");
        await GrantActionsAsync(bob.Postman, "delivery.ack");

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        var (envelopeId, deliveryId, expiresAt) = await SubmitAndDeliverAsync(
            messaging, delivery, alice, bob, TimeSpan.FromSeconds(2));

        // Hold FOR UPDATE on inbox_deliveries while ack starts BEFORE expiry, then release AFTER expiry.
        Task<DeliveryAckOutcome> racingAck;
        await using (var blocker = await OwnerAsync())
        await using (var tx = await blocker.BeginTransactionAsync())
        {
            await using (var lockCmd = new NpgsqlCommand(
                "SELECT 1 FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d FOR UPDATE", blocker, tx))
            {
                lockCmd.Parameters.AddWithValue("d", deliveryId);
                Assert.Equal(1, await lockCmd.ExecuteScalarAsync());
            }

            racingAck = messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, deliveryId, bob.DeviceId);

            // Wait until the ack transaction is actively queued behind our row lock or expires_at has passed.
            await WaitUntilAfterAsync(expiresAt);
            await tx.CommitAsync();
        }

        var outcome = await racingAck;
        Assert.Equal(409, outcome.StatusCode);
        Assert.Null(outcome.Receipt);
        Assert.Equal("expired", outcome.Reason);

        // Both recipient inbox_deliveries and sender envelopes MUST have transitioned atomically to EXPIRED.
        var senderStatus = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId);
        Assert.Equal(200, senderStatus.StatusCode);
        Assert.Equal(DeliveryState.Expired, senderStatus.Status!.State);
        Assert.False(senderStatus.Status.Delivered);
        Assert.Equal(DeliveryFailureReason.Expired, senderStatus.Status.Reason);

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal("EXPIRED", await SqlAsync(owner,
                "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", deliveryId)));
            Assert.Equal(0L, await SqlAsync(owner,
                "SELECT count(*) FROM amdn_messaging.delivery_receipts WHERE delivery_id=@d", ("d", deliveryId)));
            Assert.Equal(1L, await SqlAsync(owner,
                "SELECT count(*) FROM amdn_messaging.delivery_events WHERE envelope_id=@e AND from_state='INBOX_STORED' AND to_state='EXPIRED' AND reason='expired'",
                ("e", envelopeId)));
        }

        // Subsequent ack attempt on EXPIRED delivery continues to return 409 without creating a receipt.
        var lateAck = await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, deliveryId, bob.DeviceId);
        Assert.Equal(409, lateAck.StatusCode);
        Assert.Equal("expired", lateAck.Reason);
    }

    [Fact]
    public async Task UnauthorizedRevokedWrongDeviceAndCrossTenantAcksAreDeniedWithoutMutatingState()
    {
        var alice = await SeedMemberAsync("alice-authz");
        var bob = await SeedMemberAsync("bob-authz");
        var carol = await SeedMemberInTenantAsync("carol-authz", bob.Postman.TenantId);
        await GrantActionsAsync(alice.Postman, "message.send", "message.status", "delivery.ack");
        await GrantActionsAsync(carol.Postman, "delivery.ack");

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        var (env1, del1, exp1) = await SubmitAndDeliverAsync(messaging, delivery, alice, bob, TimeSpan.FromSeconds(3));
        var (env2, del2, _) = await SubmitAndDeliverAsync(messaging, delivery, alice, bob, TimeSpan.FromMinutes(10));
        var (env3, del3, _) = await SubmitAndDeliverAsync(messaging, delivery, alice, bob, TimeSpan.FromMinutes(10));

        // 1. Unauthenticated / invalid inputs.
        Assert.Equal(401, (await messaging.AcknowledgeDeliveryAsync(new ClaimsPrincipal(), bob.Postman.TenantId, del1, bob.DeviceId)).StatusCode);
        Assert.Equal(400, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, Guid.Empty, bob.DeviceId)).StatusCode);
        Assert.Equal(400, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del1, Guid.Empty)).StatusCode);
        Assert.Equal(400, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del1, bob.DeviceId, "read")).StatusCode);

        // 2. Missing delivery.ack grant -> 403.
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del1, bob.DeviceId)).StatusCode);
        await GrantActionsAsync(bob.Postman, "delivery.ack");

        // 3. Cross-tenant sender and same-tenant other user -> 404 (RLS hides delivery).
        Assert.Equal(404, (await messaging.AcknowledgeDeliveryAsync(Caller(alice.Subject), alice.Postman.TenantId, del1, bob.DeviceId)).StatusCode);
        Assert.Equal(404, (await messaging.AcknowledgeDeliveryAsync(Caller(alice.Subject), bob.Postman.TenantId, del1, bob.DeviceId)).StatusCode);
        Assert.Equal(404, (await messaging.AcknowledgeDeliveryAsync(Caller(carol.Subject), bob.Postman.TenantId, del1, bob.DeviceId)).StatusCode);

        // 4. Wrong device_id -> 403 without mutating state.
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del1, Guid.NewGuid())).StatusCode);

        // 5. Commit DEVICE_ACKED on del2 BEFORE revoking Bob's device/key, then verify key revocation blocks del3 and device revocation blocks replay of del2!
        var ack2 = await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del2, bob.DeviceId);
        Assert.Equal(200, ack2.StatusCode);

        // Revoke Bob's addressed key (while device is still active) -> del3 denied (403) and del2 replay denied (403).
        await using (var owner = await OwnerAsync())
        {
            await SqlAsync(owner,
                "UPDATE amdn_identity.identity_key_records SET status='revoked',revoked_at=clock_timestamp() WHERE tenant_id=@t AND key_id=@k",
                ("t", bob.Postman.TenantId), ("k", bob.KeyId));
        }
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del3, bob.DeviceId)).StatusCode);
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del2, bob.DeviceId)).StatusCode);

        // Revoke Bob's old device and activate a brand-new replacement device, then wait past exp1:
        // neither revoked old device nor replacement device may mutate del1 (even to EXPIRED) or replay del2!
        Guid replacementDeviceId;
        await using (var owner = await OwnerAsync())
        {
            await SqlAsync(owner,
                "UPDATE amdn_identity.devices SET status='revoked' WHERE tenant_id=@t AND device_id=@d",
                ("t", bob.Postman.TenantId), ("d", bob.DeviceId));
            replacementDeviceId = (Guid)(await SqlAsync(owner, """
                INSERT INTO amdn_identity.devices(tenant_id,user_id,rp_id,configuration_version,credential_id,public_key_cose,backup_eligible,backup_state,sign_count)
                VALUES(@t,@u,@rp,1,@cred,@pub,false,false,0) RETURNING device_id
                """, ("t", bob.Postman.TenantId), ("u", bob.Postman.UserId), ("rp", Rp),
                ("cred", RandomNumberGenerator.GetBytes(32)), ("pub", PublicCoseKey())))!;
            await SqlAsync(owner,
                "UPDATE amdn_identity.devices SET status='credential_active' WHERE tenant_id=@t AND device_id=@d",
                ("t", bob.Postman.TenantId), ("d", replacementDeviceId));
        }

        await WaitUntilAfterAsync(exp1);
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del1, bob.DeviceId)).StatusCode);
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del1, replacementDeviceId)).StatusCode);
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del2, bob.DeviceId)).StatusCode);
        Assert.Equal(403, (await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, del2, replacementDeviceId)).StatusCode);

        // Confirm unauthorized requests did NOT mutate del1 or del3 state (still INBOX_STORED until expiry sweep runs).
        await using (var owner = await OwnerAsync())
        {
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", del1)));
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", del3)));
            Assert.Equal("DEVICE_ACKED", await SqlAsync(owner, "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", del2)));
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT current_state FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", env1)));
            Assert.Equal("DEVICE_ACKED", await SqlAsync(owner, "SELECT current_state FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", env2)));
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT current_state FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", env3)));

            await AssertCompleteEnvelopeErrorAsync(owner, "42501",
                alice.Postman.TenantId, env3, "DEVICE_ACKED", "none",
                Issuer, bob.Subject, string.Empty, string.Empty);
            await AssertCompleteEnvelopeErrorAsync(owner, "42501",
                alice.Postman.TenantId, env3, "DEVICE_ACKED", "none",
                Issuer, bob.Subject, bob.Postman.TenantId.ToString("D"), string.Empty);
            await AssertCompleteEnvelopeErrorAsync(owner, "23514",
                alice.Postman.TenantId, env2, "DEVICE_ACKED", null,
                Issuer, bob.Subject, bob.Postman.TenantId.ToString("D"), bob.Postman.UserId.ToString("D"));
            await AssertCompleteEnvelopeErrorAsync(owner, "23514",
                alice.Postman.TenantId, env3, null, "none",
                Issuer, bob.Subject, bob.Postman.TenantId.ToString("D"), bob.Postman.UserId.ToString("D"));
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT current_state FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", env3)));
        }
    }

    [Fact]
    public async Task ExpirySweepWorkerExpiresDuePreInboxAndInboxDeliveriesAndEnforcesRoleBoundaries()
    {
        var alice = await SeedMemberAsync("alice-sweep");
        var bob = await SeedMemberAsync("bob-sweep");
        await GrantActionsAsync(alice.Postman, "message.send", "message.status");
        await GrantActionsAsync(bob.Postman, "delivery.ack");

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        // 1. Due ACCEPTED envelope (pre-relay).
        var expShort = DateTimeOffset.UtcNow.AddSeconds(2);
        var acceptedSub = await messaging.SubmitAsync(
            Caller(alice.Subject), alice.Postman.TenantId, "sw-acc-" + Guid.NewGuid().ToString("N"),
            BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48), expShort),
            CandidatePolicy);
        Assert.Equal(202, acceptedSub.StatusCode);
        var envAccepted = acceptedSub.Accepted!.EnvelopeId;
        var acceptedEventId = await GetOutboxEventIdAsync(envAccepted);

        // 2. Due QUEUED envelope.
        var queuedSub = await messaging.SubmitAsync(
            Caller(alice.Subject), alice.Postman.TenantId, "sw-que-" + Guid.NewGuid().ToString("N"),
            BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48), expShort),
            CandidatePolicy);
        Assert.Equal(202, queuedSub.StatusCode);
        var envQueued = queuedSub.Accepted!.EnvelopeId;
        var queuedEventId = await GetOutboxEventIdAsync(envQueued);
        Assert.Equal("QUEUED", (await delivery.MarkOutboxPublishedAsync(queuedEventId)).EnvelopeState);

        // 3. Due INBOX_STORED delivery.
        var (envInboxDue, delInboxDue, _) = await SubmitAndDeliverAsync(messaging, delivery, alice, bob, TimeSpan.FromSeconds(2));

        // 4. Unexpired INBOX_STORED delivery (10m horizon).
        var (envUnexpired, delUnexpired, _) = await SubmitAndDeliverAsync(messaging, delivery, alice, bob, TimeSpan.FromMinutes(10));

        await WaitUntilAfterAsync(expShort.AddMilliseconds(500));

        // Run the real ExpirySweepWorker background service deterministically against PostgreSQL 18
        // (without racing OutboxRelayWorker) and verify it sweeps all three due items while preserving unexpired rows.
        var suffix = Guid.NewGuid().ToString("N")[..12];
        var workerSettings = new DeliveryWorkerSettings
        {
            Enabled = true,
            DatabaseConnectionString = _state.IdentityConnection("delivery"),
            MaximumPoolSize = 2,
            NatsUrl = $"nats://127.0.0.1:{_state.NatsPort}",
            NatsAuthToken = _state.NatsToken,
            StreamName = $"AMDN_SWEEP_{suffix.ToUpperInvariant()}",
            SubjectName = $"amdn.sweep.{suffix}",
            ConsumerName = $"sweep_{suffix}",
            BatchSize = 50,
            PollIntervalMs = 100,
            MaxDeliverAttempts = 3,
            AckWaitSeconds = 5
        };
        await using var runtime = new DeliveryWorkerRuntime(Options.Create(workerSettings));
        using var loggerFactory = LoggerFactory.Create(_ => { });
        using var sweepWorker = new ExpirySweepWorker(runtime, new ExpirySweepProcessor(runtime), loggerFactory.CreateLogger<ExpirySweepWorker>());
        await sweepWorker.StartAsync(CancellationToken.None);
        try
        {
            await WaitUntilAsync(async () =>
            {
                var s1 = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envAccepted);
                var s2 = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envQueued);
                var s3 = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envInboxDue);
                return s1.Status?.State == DeliveryState.Expired
                    && s2.Status?.State == DeliveryState.Expired
                    && s3.Status?.State == DeliveryState.Expired;
            }, TimeSpan.FromSeconds(10));
        }
        finally
        {
            await sweepWorker.StopAsync(CancellationToken.None);
        }

        // Verify all three due rows are EXPIRED, unexpired row stays INBOX_STORED, and late publish/delivery/ack stay safe.
        Assert.Equal(DeliveryState.InboxStored, (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envUnexpired)).Status!.State);
        var ackExpired = await messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, delInboxDue, bob.DeviceId);
        Assert.Equal(409, ackExpired.StatusCode);
        Assert.Equal("expired", ackExpired.Reason);

        var latePub = await delivery.MarkOutboxPublishedAsync(acceptedEventId);
        Assert.Equal("ok", latePub.Outcome);
        Assert.Equal("EXPIRED", latePub.EnvelopeState);

        var lateDeliver = await delivery.DeliverToInboxAsync(
            acceptedEventId, alice.Postman.TenantId, envAccepted,
            bob.Postman.TenantId, bob.Postman.UserId, bob.DeviceId, bob.KeyId);
        Assert.Equal("expired", lateDeliver.Outcome);
        Assert.Null(lateDeliver.DeliveryId);

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal("EXPIRED", await SqlAsync(owner, "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", delInboxDue)));
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", delUnexpired)));
            Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.inbox_deliveries WHERE envelope_id=@e", ("e", envAccepted)));
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.delivery_events WHERE envelope_id=@e AND from_state='ACCEPTED' AND to_state='EXPIRED' AND reason='expired'", ("e", envAccepted)));
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.delivery_events WHERE envelope_id=@e AND from_state='QUEUED' AND to_state='EXPIRED' AND reason='expired'", ("e", envQueued)));
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.delivery_events WHERE envelope_id=@e AND from_state='INBOX_STORED' AND to_state='EXPIRED' AND reason='expired'", ("e", envInboxDue)));

            // Executor privilege checks: no DELETE/TRUNCATE and no UPDATE on immutable ciphertext.
            Assert.Equal(false, await SqlAsync(owner, "SELECT has_table_privilege('amdn_messaging_executor','amdn_messaging.inbox_deliveries','DELETE')"));
            Assert.Equal(false, await SqlAsync(owner, "SELECT has_table_privilege('amdn_messaging_executor','amdn_messaging.delivery_receipts','DELETE')"));
            Assert.Equal(false, await SqlAsync(owner, "SELECT has_column_privilege('amdn_messaging_executor','amdn_messaging.inbox_deliveries','ciphertext','UPDATE')"));
        }

        // Direct internal helper and cross-boundary function calls are denied to harness_messaging_app and harness_delivery_worker.
        await using (var app = new NpgsqlConnection(_state.IdentityConnection("messaging")))
        {
            await app.OpenAsync();
            foreach (var sql in new[]
            {
                "SELECT * FROM amdn_messaging.inbox_deliveries",
                "SELECT * FROM amdn_messaging.delivery_receipts",
                "SELECT amdn_messaging.lock_recipient_device_key(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid())",
                "SELECT amdn_messaging.complete_inbox_envelope_state(gen_random_uuid(),gen_random_uuid(),'DEVICE_ACKED','none')",
                "SELECT amdn_delivery.expire_due_deliveries(10)",
                "SELECT amdn_delivery.sweep_due_expiries(10)"
            })
                await AssertInsufficientPrivilegeAsync(app, sql);
        }

        await using (var worker = new NpgsqlConnection(_state.IdentityConnection("delivery")))
        {
            await worker.OpenAsync();
            foreach (var sql in new[]
            {
                "SELECT amdn_delivery.sweep_due_expiries(10)",
                "SELECT amdn_messaging.acknowledge_delivery(gen_random_uuid(),'https://x.invalid','x',gen_random_uuid(),gen_random_uuid(),'device_stored')",
                "SELECT amdn_messaging.complete_inbox_envelope_state(gen_random_uuid(),gen_random_uuid(),'DEVICE_ACKED','none')"
            })
                await AssertInsufficientPrivilegeAsync(worker, sql);
        }
    }

    [Fact]
    public async Task ConcurrentAckAndExpirySweepRemainDeadlockFreeAndConsistent()
    {
        var alice = await SeedMemberAsync("alice-conc");
        var bob = await SeedMemberAsync("bob-conc");
        await GrantActionsAsync(alice.Postman, "message.send", "message.status");
        await GrantActionsAsync(bob.Postman, "delivery.ack");

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        var pairs = new List<(Guid EnvelopeId, Guid DeliveryId)>();
        var expiry = DateTimeOffset.UtcNow.AddSeconds(2);
        for (var i = 0; i < 6; i++)
        {
            var body = BuildSubmissionBody(
                Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId,
                RandomNumberGenerator.GetBytes(32), expiry);
            var sub = await messaging.SubmitAsync(
                Caller(alice.Subject), alice.Postman.TenantId, $"conc-{i}-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy);
            Assert.Equal(202, sub.StatusCode);
            var envId = sub.Accepted!.EnvelopeId;
            var eventId = await GetOutboxEventIdAsync(envId);
            var del = await delivery.DeliverToInboxAsync(
                eventId, alice.Postman.TenantId, envId,
                bob.Postman.TenantId, bob.Postman.UserId, bob.DeviceId, bob.KeyId);
            Assert.Equal("inbox_stored", del.Outcome);
            pairs.Add((envId, del.DeliveryId!.Value));
        }

        // Wait until right before expiry so ack and expiry sweep contend concurrently across the boundary.
        var waitBefore = expiry - DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(150);
        if (waitBefore > TimeSpan.Zero) await Task.Delay(waitBefore);

        var ackTasks = pairs.Select(p =>
            messaging.AcknowledgeDeliveryAsync(Caller(bob.Subject), bob.Postman.TenantId, p.DeliveryId, bob.DeviceId)).ToArray();
        var sweepTask = Task.Run(async () =>
        {
            for (var round = 0; round < 6; round++)
            {
                _ = await delivery.ExpireDueDeliveriesAsync(100);
                await Task.Delay(60);
            }
        });

        var ackResults = await Task.WhenAll(ackTasks);
        await sweepTask;

        await using var owner = await OwnerAsync();
        for (var i = 0; i < pairs.Count; i++)
        {
            var (envId, delId) = pairs[i];
            var ack = ackResults[i];
            var inboxState = (string)(await SqlAsync(owner, "SELECT state FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", delId)))!;
            var envState = (string)(await SqlAsync(owner, "SELECT current_state FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", envId)))!;
            var receipts = (long)(await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.delivery_receipts WHERE delivery_id=@d", ("d", delId)))!;

            Assert.Equal(inboxState, envState);
            if (ack.StatusCode == 200)
            {
                Assert.Equal("DEVICE_ACKED", inboxState);
                Assert.Equal(1L, receipts);
            }
            else
            {
                Assert.Equal(409, ack.StatusCode);
                Assert.Equal("expired", ack.Reason);
                Assert.Equal("EXPIRED", inboxState);
                Assert.Equal(0L, receipts);
            }
        }
    }

    private async Task<(Guid EnvelopeId, Guid DeliveryId, DateTimeOffset ExpiresAt)> SubmitAndDeliverAsync(
        MessagingStore messaging,
        DeliveryStore delivery,
        SeededMember sender,
        SeededMember recipient,
        TimeSpan ttl)
    {
        var expiresAt = DateTimeOffset.UtcNow.Add(ttl);
        var body = BuildSubmissionBody(
            Guid.NewGuid(), Guid.NewGuid(), recipient.Address, recipient.DeviceId, recipient.KeyId,
            RandomNumberGenerator.GetBytes(64), expiresAt);
        var sub = await messaging.SubmitAsync(
            Caller(sender.Subject), sender.Postman.TenantId, "f33-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy);
        Assert.Equal(202, sub.StatusCode);
        var envelopeId = sub.Accepted!.EnvelopeId;

        var eventId = await GetOutboxEventIdAsync(envelopeId);
        var pub = await delivery.MarkOutboxPublishedAsync(eventId);
        Assert.Equal("ok", pub.Outcome);

        var del = await delivery.DeliverToInboxAsync(
            eventId, sender.Postman.TenantId, envelopeId,
            recipient.Postman.TenantId, recipient.Postman.UserId, recipient.DeviceId, recipient.KeyId);
        Assert.Equal("inbox_stored", del.Outcome);
        Assert.NotNull(del.DeliveryId);
        return (envelopeId, del.DeliveryId.Value, expiresAt);
    }

    private async Task<Guid> GetOutboxEventIdAsync(Guid envelopeId)
    {
        await using var owner = await OwnerAsync();
        return (Guid)(await SqlAsync(owner, "SELECT event_id FROM amdn_messaging.outbox_events WHERE envelope_id=@e", ("e", envelopeId)))!;
    }

    private async Task<SeededMember> SeedMemberAsync(string label)
    {
        await using var provisioning = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var tenant = await new IdentityProvisioner(provisioning).CreateTenantAsync();
        return await SeedMemberInTenantAsync(label, tenant);
    }

    private async Task<SeededMember> SeedMemberInTenantAsync(string label, Guid tenantId)
    {
        await using var provisioning = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(provisioning);
        var subject = $"{label}-{Guid.NewGuid():N}";
        var postman = await provisioner.EnsureMemberAsync(tenantId, Issuer, subject);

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
            ("p", CandidateProfile), ("bytes", RandomNumberGenerator.GetBytes(64))))!;

        await SqlAsync(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@t,@u,@p,@a)
            """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", address));

        return new SeededMember(postman, subject, deviceId, keyId, address);
    }

    private async Task GrantActionsAsync(PersonalPostman postman, params string[] actions)
    {
        await using var owner = await OwnerAsync();
        foreach (var action in actions)
        {
            await SqlAsync(owner, """
                INSERT INTO amdn_messaging.messaging_grants(tenant_id,user_id,postman_id,action,status,expires_at)
                VALUES(@t,@u,@p,@a,'active',clock_timestamp()+interval '1 hour')
                ON CONFLICT (tenant_id,user_id,action) DO UPDATE SET expires_at=EXCLUDED.expires_at
                """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", action));
        }
    }

    private static byte[] BuildSubmissionBody(
        Guid clientMessageId,
        Guid conversationId,
        string recipientAddress,
        Guid expectedDeviceId,
        Guid expectedKeyId,
        byte[] ciphertext,
        DateTimeOffset expiresAt)
    {
        var createdAt = DateTimeOffset.UtcNow;
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = "amdn-envelope/1",
            client_message_id = clientMessageId.ToString("D"),
            conversation_id = conversationId.ToString("D"),
            recipient = new
            {
                address = recipientAddress,
                expected_device_id = expectedDeviceId.ToString("D"),
                expected_key_id = expectedKeyId.ToString("D")
            },
            created_at = createdAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"),
            expires_at = expiresAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"),
            payload = new
            {
                content_type = "application/octet-stream",
                encryption_profile = CandidateProfile,
                ciphertext = MessageSubmissionParser.EncodeBase64Url(ciphertext)
            }
        });
    }

    private static byte[] PublicCoseKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        var writer = new CborWriter();
        writer.WriteStartMap(5);
        writer.WriteInt32(1); writer.WriteInt32(2);
        writer.WriteInt32(3); writer.WriteInt32(-7);
        writer.WriteInt32(-1); writer.WriteInt32(1);
        writer.WriteInt32(-2); writer.WriteByteString(p.Q.X!);
        writer.WriteInt32(-3); writer.WriteByteString(p.Q.Y!);
        writer.WriteEndMap();
        return writer.Encode();
    }

    private async Task WaitUntilAfterAsync(DateTimeOffset target)
    {
        var remaining = target - DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(250);
        if (remaining > TimeSpan.Zero) await Task.Delay(remaining);
        // Ensure PostgreSQL server clock_timestamp() is strictly past target too.
        await using var owner = await OwnerAsync();
        for (var i = 0; i < 20; i++)
        {
            var passed = (bool)(await SqlAsync(owner, "SELECT clock_timestamp() >= @t", ("t", target)))!;
            if (passed) return;
            await Task.Delay(150);
        }
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> predicate, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (await predicate()) return;
            await Task.Delay(100);
        }
        Assert.True(await predicate(), "Timed out waiting for expected expiry sweep state.");
    }

    private async Task<NpgsqlConnection> OwnerAsync()
    {
        var connection = new NpgsqlConnection(_state.IdentityConnection("migrator"));
        await connection.OpenAsync();
        await using var role = new NpgsqlCommand("SET ROLE amdn_identity_owner", connection);
        await role.ExecuteNonQueryAsync();
        return connection;
    }

    private static async Task<object?> SqlAsync(NpgsqlConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return await command.ExecuteScalarAsync();
    }

    private static async Task AssertInsufficientPrivilegeAsync(NpgsqlConnection connection, string sql)
    {
        var error = await Assert.ThrowsAsync<PostgresException>(() => SqlAsync(connection, sql));
        Assert.Equal("42501", error.SqlState);
    }

    private static async Task AssertCompleteEnvelopeErrorAsync(
        NpgsqlConnection owner,
        string expectedSqlState,
        Guid senderTenantId,
        Guid envelopeId,
        string? newState,
        string? reason,
        string issuer,
        string subject,
        string tenantId,
        string userId)
    {
        await using var tx = await owner.BeginTransactionAsync();
        await using (var role = new NpgsqlCommand("SET LOCAL ROLE amdn_messaging_executor", owner, tx))
            await role.ExecuteNonQueryAsync();
        await using (var ctx = new NpgsqlCommand("""
            SELECT set_config('amdn.issuer',@iss,true),
                   set_config('amdn.subject',@sub,true),
                   set_config('amdn.tenant_id',@t,true),
                   set_config('amdn.user_id',@u,true)
            """, owner, tx))
        {
            ctx.Parameters.AddWithValue("iss", issuer);
            ctx.Parameters.AddWithValue("sub", subject);
            ctx.Parameters.AddWithValue("t", tenantId);
            ctx.Parameters.AddWithValue("u", userId);
            await ctx.ExecuteNonQueryAsync();
        }

        await using var cmd = new NpgsqlCommand(
            "SELECT amdn_messaging.complete_inbox_envelope_state(@t,@e,@s,@r)", owner, tx);
        cmd.Parameters.AddWithValue("t", senderTenantId);
        cmd.Parameters.AddWithValue("e", envelopeId);
        cmd.Parameters.Add("s", NpgsqlTypes.NpgsqlDbType.Text).Value = (object?)newState ?? DBNull.Value;
        cmd.Parameters.Add("r", NpgsqlTypes.NpgsqlDbType.Text).Value = (object?)reason ?? DBNull.Value;

        var error = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteScalarAsync());
        Assert.Equal(expectedSqlState, error.SqlState);
        await tx.RollbackAsync();
    }

    private static async Task AssertCheckViolationAsync(NpgsqlConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        var error = await Assert.ThrowsAsync<PostgresException>(() => SqlAsync(connection, sql, parameters));
        Assert.Equal("23514", error.SqlState);
    }
}
