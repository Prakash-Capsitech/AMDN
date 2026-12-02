using System.Formats.Cbor;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using AMDN.Identity.Authentication;
using AMDN.Identity.Membership;
using AMDN.Infrastructure.Identity;
using AMDN.Infrastructure.Messaging;
using AMDN.Messaging.Envelopes;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F3.1 durable inbox, processed-events and execute-only delivery worker boundary tests
// against real PostgreSQL 18. No running JetStream worker loop or Gateway inbox HTTP route yet.
public sealed class DeliveryStorageTests
{
    private const string Issuer = "https://delivery-storage.invalid";
    private const string Rp = "delivery-storage.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private static readonly EnvelopeValidationPolicy CandidatePolicy = new([CandidateProfile]);
    private readonly RunState _state = RunState.Load();

    private sealed record SeededMember(
        PersonalPostman Postman,
        string Subject,
        Guid DeviceId,
        Guid KeyId,
        string Address);

    private NpgsqlDataSource MessagingPool() => MessagingDatabase.Pool(_state.IdentityConnection("messaging"), 1);
    private NpgsqlDataSource DeliveryPool() => DeliveryDatabase.Pool(_state.IdentityConnection("delivery"), 1);
    private static ClaimsPrincipal Caller(string subject) =>
        new(new ClaimsIdentity([new("iss", Issuer), new("sub", subject)], IdentityAuthentication.Scheme));

    [Fact]
    public async Task ClaimOutboxPublishAndDeliverAdvancesStatesMonotonicallyAndDeduplicatesDuplicates()
    {
        var alice = await SeedMemberAsync("alice-del");
        var bob = await SeedMemberAsync("bob-del");
        await GrantAllMessagingActionsAsync(alice.Postman);

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        // 1. Submit first envelope -> ACCEPTED (v1) + pending outbox event.
        var ciphertext1 = RandomNumberGenerator.GetBytes(80);
        var body1 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, ciphertext1);
        var sub1 = await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "del-1-" + Guid.NewGuid().ToString("N"), body1, CandidatePolicy);
        Assert.Equal(202, sub1.StatusCode);
        var env1Id = sub1.Accepted!.EnvelopeId;

        var claimed = await delivery.ClaimPendingOutboxAsync(100);
        var job1 = Assert.Single(claimed, e => e.EnvelopeId == env1Id);
        Assert.Equal(alice.Postman.TenantId, job1.SenderTenantId);
        Assert.Equal(bob.Postman.TenantId, job1.RecipientTenantId);
        Assert.Equal(bob.Postman.UserId, job1.RecipientUserId);
        Assert.Equal(bob.DeviceId, job1.RecipientDeviceId);
        Assert.Equal(bob.KeyId, job1.RecipientKeyId);

        // 2. Mark published -> ACCEPTED -> QUEUED (v2); repeat call is idempotent.
        var pub1 = await delivery.MarkOutboxPublishedAsync(job1.EventId);
        Assert.Equal("ok", pub1.Outcome);
        Assert.False(pub1.AlreadyPublished);
        Assert.Equal("QUEUED", pub1.EnvelopeState);

        var pub1Again = await delivery.MarkOutboxPublishedAsync(job1.EventId);
        Assert.Equal("ok", pub1Again.Outcome);
        Assert.True(pub1Again.AlreadyPublished);
        Assert.Equal("QUEUED", pub1Again.EnvelopeState);

        var queuedStatus = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env1Id);
        Assert.Equal(200, queuedStatus.StatusCode);
        Assert.Equal(DeliveryState.Queued, queuedStatus.Status!.State);
        Assert.Equal(2L, queuedStatus.Status.StateVersion);
        Assert.False(queuedStatus.Status.Delivered);

        // 3. Deliver to recipient inbox -> QUEUED -> INBOX_STORED (v3); duplicate redelivery is idempotent.
        var del1 = await delivery.DeliverToInboxAsync(
            job1.EventId, job1.SenderTenantId, job1.EnvelopeId,
            job1.RecipientTenantId, job1.RecipientUserId, job1.RecipientDeviceId, job1.RecipientKeyId);
        Assert.Equal("inbox_stored", del1.Outcome);
        Assert.False(del1.Duplicate);
        Assert.NotNull(del1.DeliveryId);

        var dup1 = await delivery.DeliverToInboxAsync(
            job1.EventId, job1.SenderTenantId, job1.EnvelopeId,
            job1.RecipientTenantId, job1.RecipientUserId, job1.RecipientDeviceId, job1.RecipientKeyId);
        Assert.Equal("inbox_stored", dup1.Outcome);
        Assert.True(dup1.Duplicate);
        Assert.Equal(del1.DeliveryId, dup1.DeliveryId);

        var storedStatus = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env1Id);
        Assert.Equal(DeliveryState.InboxStored, storedStatus.Status!.State);
        Assert.Equal(3L, storedStatus.Status.StateVersion);
        Assert.False(storedStatus.Status.Delivered);

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.inbox_deliveries WHERE tenant_id=@t AND envelope_id=@e", ("t", bob.Postman.TenantId), ("e", env1Id)));
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.processed_events WHERE event_id=@ev AND outcome='inbox_stored'", ("ev", job1.EventId)));
            var inboxCipher = (byte[])(await SqlAsync(owner, "SELECT ciphertext FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", del1.DeliveryId.Value)))!;
            Assert.Equal(ciphertext1, inboxCipher);
        }

        // 4. Out-of-order late QUEUED: deliver directly from ACCEPTED -> INBOX_STORED (v2), then mark published must NOT regress state.
        var body2 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(64));
        var sub2 = await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "del-2-" + Guid.NewGuid().ToString("N"), body2, CandidatePolicy);
        var env2Id = sub2.Accepted!.EnvelopeId;
        var job2 = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == env2Id);

        var del2 = await delivery.DeliverToInboxAsync(
            job2.EventId, job2.SenderTenantId, job2.EnvelopeId,
            job2.RecipientTenantId, job2.RecipientUserId, job2.RecipientDeviceId, job2.RecipientKeyId);
        Assert.Equal("inbox_stored", del2.Outcome);

        var latePub = await delivery.MarkOutboxPublishedAsync(job2.EventId);
        Assert.Equal("ok", latePub.Outcome);
        Assert.Equal("INBOX_STORED", latePub.EnvelopeState);

        var status2 = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env2Id);
        Assert.Equal(DeliveryState.InboxStored, status2.Status!.State);
        Assert.Equal(2L, status2.Status.StateVersion);
    }

    [Fact]
    public async Task ForgedBrokerClaimsPolicyDenialsIdentityChangesAndPostInboxFailureAreHandledSafely()
    {
        var alice = await SeedMemberAsync("alice-neg");
        var bob = await SeedMemberAsync("bob-neg");
        await GrantAllMessagingActionsAsync(alice.Postman);

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        // 1. Forged broker routing claims are rejected without writing to inbox.
        var body1 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48));
        var env1Id = (await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "neg-1-" + Guid.NewGuid().ToString("N"), body1, CandidatePolicy)).Accepted!.EnvelopeId;
        var job1 = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == env1Id);

        Assert.Equal("conflict", (await delivery.DeliverToInboxAsync(job1.EventId, job1.SenderTenantId, job1.EnvelopeId,
            Guid.NewGuid(), job1.RecipientUserId, job1.RecipientDeviceId, job1.RecipientKeyId)).Outcome);
        Assert.Equal("conflict", (await delivery.DeliverToInboxAsync(job1.EventId, job1.SenderTenantId, job1.EnvelopeId,
            job1.RecipientTenantId, Guid.NewGuid(), job1.RecipientDeviceId, job1.RecipientKeyId)).Outcome);
        Assert.Equal("conflict", (await delivery.DeliverToInboxAsync(job1.EventId, job1.SenderTenantId, job1.EnvelopeId,
            job1.RecipientTenantId, job1.RecipientUserId, Guid.NewGuid(), job1.RecipientKeyId)).Outcome);
        Assert.Equal("conflict", (await delivery.DeliverToInboxAsync(job1.EventId, job1.SenderTenantId, job1.EnvelopeId,
            job1.RecipientTenantId, job1.RecipientUserId, job1.RecipientDeviceId, Guid.NewGuid())).Outcome);
        Assert.Equal("not_found", (await delivery.DeliverToInboxAsync(Guid.NewGuid(), job1.SenderTenantId, job1.EnvelopeId,
            job1.RecipientTenantId, job1.RecipientUserId, job1.RecipientDeviceId, job1.RecipientKeyId)).Outcome);

        // Deliver job1 cleanly, then prove RecordDeliveryFailureAsync CANNOT turn INBOX_STORED into FAILED.
        Assert.Equal("inbox_stored", (await delivery.DeliverToInboxAsync(job1.EventId, job1.SenderTenantId, job1.EnvelopeId,
            job1.RecipientTenantId, job1.RecipientUserId, job1.RecipientDeviceId, job1.RecipientKeyId)).Outcome);
        var postInboxFail = await delivery.RecordDeliveryFailureAsync(job1.EventId, job1.SenderTenantId, job1.EnvelopeId, "retry_exhausted");
        Assert.Equal("not_eligible", postInboxFail.Outcome);
        Assert.Equal("INBOX_STORED", postInboxFail.CurrentState);
        Assert.Equal(DeliveryState.InboxStored, (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env1Id)).Status!.State);

        // 2. Permanent failure before INBOX_STORED transitions ACCEPTED -> FAILED (retry_exhausted).
        var body2 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48));
        var env2Id = (await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "neg-2-" + Guid.NewGuid().ToString("N"), body2, CandidatePolicy)).Accepted!.EnvelopeId;
        var job2 = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == env2Id);
        var permFail = await delivery.RecordDeliveryFailureAsync(job2.EventId, job2.SenderTenantId, job2.EnvelopeId, "retry_exhausted");
        Assert.Equal("failed_permanent", permFail.Outcome);
        Assert.Equal("retry_exhausted", permFail.Reason);
        var failedStatus2 = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env2Id)).Status!;
        Assert.Equal(DeliveryState.Failed, failedStatus2.State);
        Assert.Equal(DeliveryFailureReason.RetryExhausted, failedStatus2.Reason);

        // 3. Recipient receive_enabled=false before delivery transitions to FAILED (policy_denied) with 0 inbox rows.
        var body3 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48));
        var env3Id = (await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "neg-3-" + Guid.NewGuid().ToString("N"), body3, CandidatePolicy)).Accepted!.EnvelopeId;
        var job3 = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == env3Id);
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.postmen SET receive_enabled=false WHERE tenant_id=@t AND postman_id=@p", ("t", bob.Postman.TenantId), ("p", bob.Postman.PostmanId));
        var denied = await delivery.DeliverToInboxAsync(job3.EventId, job3.SenderTenantId, job3.EnvelopeId,
            job3.RecipientTenantId, job3.RecipientUserId, job3.RecipientDeviceId, job3.RecipientKeyId);
        Assert.Equal("failed_permanent", denied.Outcome);
        Assert.Equal("policy_denied", denied.Reason);
        var failedStatus3 = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env3Id)).Status!;
        Assert.Equal(DeliveryState.Failed, failedStatus3.State);
        Assert.Equal(DeliveryFailureReason.PolicyDenied, failedStatus3.Reason);

        // 4. Re-enable receive, submit env4, then revoke recipient device -> FAILED (identity_changed) with 0 inbox rows.
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.postmen SET receive_enabled=true WHERE tenant_id=@t AND postman_id=@p", ("t", bob.Postman.TenantId), ("p", bob.Postman.PostmanId));
        var body4 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48));
        var env4Id = (await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "neg-4-" + Guid.NewGuid().ToString("N"), body4, CandidatePolicy)).Accepted!.EnvelopeId;
        var job4 = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == env4Id);
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.devices SET status='revoked' WHERE tenant_id=@t AND device_id=@d", ("t", bob.Postman.TenantId), ("d", bob.DeviceId));
        var idChanged = await delivery.DeliverToInboxAsync(job4.EventId, job4.SenderTenantId, job4.EnvelopeId,
            job4.RecipientTenantId, job4.RecipientUserId, job4.RecipientDeviceId, job4.RecipientKeyId);
        Assert.Equal("failed_permanent", idChanged.Outcome);
        Assert.Equal("identity_changed", idChanged.Reason);
        var failedStatus4 = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env4Id)).Status!;
        Assert.Equal(DeliveryState.Failed, failedStatus4.State);
        Assert.Equal(DeliveryFailureReason.IdentityChanged, failedStatus4.Reason);

        await using (var owner = await OwnerAsync())
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.inbox_deliveries WHERE tenant_id=@t", ("t", bob.Postman.TenantId)));
    }

    [Fact]
    public async Task DeliveryRechecksExpiryAfterRecipientAuthorizationLockWaits()
    {
        var alice = await SeedMemberAsync("alice-exp");
        var bob = await SeedMemberAsync("bob-exp");
        await GrantAllMessagingActionsAsync(alice.Postman);

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        // 1. Block on recipient user row lock until after expires_at while device stays active -> EXPIRED with 0 inbox rows.
        var body1 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48), TimeSpan.FromSeconds(3));
        var sub1 = await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "exp-1-" + Guid.NewGuid().ToString("N"), body1, CandidatePolicy);
        Assert.Equal(202, sub1.StatusCode);
        var env1Id = sub1.Accepted!.EnvelopeId;
        var job1 = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == env1Id);

        var res1 = await DeliverWhileHoldingLockPastExpiryAsync(
            delivery, job1,
            "SELECT 1 FROM amdn_identity.users WHERE tenant_id=@t AND user_id=@u FOR UPDATE",
            ("t", bob.Postman.TenantId), ("u", bob.Postman.UserId));
        Assert.Equal("expired", res1.Outcome);
        Assert.False(res1.Duplicate);
        Assert.Null(res1.DeliveryId);

        var status1 = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env1Id)).Status!;
        Assert.Equal(DeliveryState.Expired, status1.State);
        Assert.Equal(DeliveryFailureReason.Expired, status1.Reason);

        // 2. Block on recipient device row lock while revoking device until after expires_at -> EXPIRED (not FAILED).
        var body2 = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48), TimeSpan.FromSeconds(3));
        var sub2 = await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "exp-2-" + Guid.NewGuid().ToString("N"), body2, CandidatePolicy);
        Assert.Equal(202, sub2.StatusCode);
        var env2Id = sub2.Accepted!.EnvelopeId;
        var job2 = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == env2Id);

        var res2 = await DeliverWhileHoldingLockPastExpiryAsync(
            delivery, job2,
            "UPDATE amdn_identity.devices SET status='revoked' WHERE tenant_id=@t AND device_id=@d",
            ("t", bob.Postman.TenantId), ("d", bob.DeviceId));
        Assert.Equal("expired", res2.Outcome);
        Assert.False(res2.Duplicate);
        Assert.Null(res2.DeliveryId);

        var status2 = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, env2Id)).Status!;
        Assert.Equal(DeliveryState.Expired, status2.State);
        Assert.Equal(DeliveryFailureReason.Expired, status2.Reason);

        await using var owner = await OwnerAsync();
        Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.inbox_deliveries WHERE tenant_id=@t", ("t", bob.Postman.TenantId)));
        foreach (var (eventId, envelopeId) in new[] { (job1.EventId, env1Id), (job2.EventId, env2Id) })
        {
            Assert.Equal(true, await SqlAsync(owner, """
                SELECT p.outcome='expired' AND p.delivery_id IS NULL AND p.processed_at >= e.expires_at
                FROM amdn_messaging.processed_events p
                JOIN amdn_messaging.envelopes e ON e.envelope_id=p.envelope_id
                WHERE p.event_id=@ev AND e.envelope_id=@env
                """, ("ev", eventId), ("env", envelopeId)));
        }
    }

    [Fact]
    public async Task AdvanceEnvelopeStateRejectsUnusedF31Transitions()
    {
        var alice = await SeedMemberAsync("alice-adv");
        var bob = await SeedMemberAsync("bob-adv");
        await GrantAllMessagingActionsAsync(alice.Postman);

        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var messaging = new MessagingStore(msgPool);
        var delivery = new DeliveryStore(delPool);

        var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48));
        var envId = (await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "adv-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy)).Accepted!.EnvelopeId;
        var job = Assert.Single(await delivery.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == envId);

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal("ACCEPTED", await SqlAsync(owner, "SELECT amdn_delivery.advance_envelope_state(@t,@e,'QUEUED','none')", ("t", alice.Postman.TenantId), ("e", envId)));
            var accepted = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envId)).Status!;
            Assert.Equal(DeliveryState.Accepted, accepted.State);
            Assert.Equal(1L, accepted.StateVersion);
        }

        Assert.Equal("inbox_stored", (await delivery.DeliverToInboxAsync(job.EventId, job.SenderTenantId, job.EnvelopeId,
            job.RecipientTenantId, job.RecipientUserId, job.RecipientDeviceId, job.RecipientKeyId)).Outcome);

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT amdn_delivery.advance_envelope_state(@t,@e,'DEVICE_ACKED','none')", ("t", alice.Postman.TenantId), ("e", envId)));
            Assert.Equal("INBOX_STORED", await SqlAsync(owner, "SELECT amdn_delivery.advance_envelope_state(@t,@e,'EXPIRED','expired')", ("t", alice.Postman.TenantId), ("e", envId)));
            var stored = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envId)).Status!;
            Assert.Equal(DeliveryState.InboxStored, stored.State);
            Assert.Equal(2L, stored.StateVersion);
        }
    }

    [Fact]
    public async Task DeliveryPoolGuardsRoleBoundariesForcedRlsAndTriggersHold()
    {
        // DeliveryDatabase.Pool rejects every foreign login, startup options and sync open.
        foreach (var wrong in new[] { "runtime", "provisioner", "enrollment", "migrator", "dual", "messaging" })
        {
            await using var rejected = DeliveryDatabase.Pool(_state.IdentityConnection(wrong), 1);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await rejected.OpenConnectionAsync(); });
        }
        Assert.Throws<ArgumentException>(() =>
            DeliveryDatabase.Pool(_state.IdentityConnection("delivery") + ";Options=-c role=amdn_identity_owner", 1));
        await using (var syncCheck = DeliveryPool())
            Assert.Throws<NotSupportedException>(() => { using var _ = syncCheck.OpenConnection(); });

        // Guard rejects an otherwise valid delivery login owning a table in amdn_delivery.
        await using (var owner = await OwnerAsync())
        await using (var login = new NpgsqlConnection(_state.IdentityConnection("delivery")))
        {
            await login.OpenAsync();
            var fullTable = "amdn_delivery.pool_guard_" + Guid.NewGuid().ToString("N");
            try
            {
                await SqlAsync(owner, "GRANT CREATE ON SCHEMA amdn_delivery TO harness_delivery_worker");
                await SqlAsync(login, $"CREATE TABLE {fullTable}(id integer)");
                await SqlAsync(owner, "REVOKE CREATE ON SCHEMA amdn_delivery FROM harness_delivery_worker");
                await using var rejected = DeliveryPool();
                await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await rejected.OpenConnectionAsync(); });
            }
            finally
            {
                await SqlAsync(owner, "REVOKE CREATE ON SCHEMA amdn_delivery FROM harness_delivery_worker");
                await SqlAsync(owner, $"DROP TABLE IF EXISTS {fullTable}");
            }
        }

        // Size-one pool reuses the same backend with zero residual amdn.delivery_* settings.
        await using (var pool = DeliveryPool())
        {
            int pid;
            await using (var first = await pool.OpenConnectionAsync())
                pid = (int)(await SqlAsync(first, "SELECT pg_backend_pid()"))!;
            _ = await new DeliveryStore(pool).ClaimPendingOutboxAsync(5);
            await using var second = await pool.OpenConnectionAsync();
            Assert.Equal(pid, await SqlAsync(second, "SELECT pg_backend_pid()"));
            foreach (var setting in new[] { "amdn.delivery_tenant_id", "amdn.delivery_user_id", "amdn.tenant_id", "amdn.user_id" })
                Assert.Equal("", await SqlAsync(second, "SELECT coalesce(current_setting(@n,true),'')", ("n", setting)));
        }

        // Direct table and internal helper access is denied to harness_delivery_worker.
        await using (var worker = new NpgsqlConnection(_state.IdentityConnection("delivery")))
        {
            await worker.OpenAsync();
            foreach (var sql in new[]
            {
                "SELECT * FROM amdn_messaging.inbox_deliveries",
                "SELECT * FROM amdn_messaging.processed_events",
                "SELECT * FROM amdn_messaging.delivery_receipts",
                "SELECT * FROM amdn_messaging.envelopes",
                "SELECT * FROM amdn_messaging.outbox_events",
                "SELECT * FROM amdn_identity.tenants",
                "SELECT amdn_delivery.load_pending_outbox(5)",
                "SELECT amdn_delivery.publish_outbox_and_queue(gen_random_uuid())",
                "SELECT * FROM amdn_delivery.verify_outbox_envelope(gen_random_uuid(),gen_random_uuid(),gen_random_uuid())",
                "SELECT amdn_delivery.set_recipient_context(gen_random_uuid(),gen_random_uuid())",
                "SELECT amdn_messaging.authorize_action(gen_random_uuid(),'https://x.invalid','x','message.send')"
            })
                await AssertInsufficientPrivilegeAsync(worker, sql);
        }

        // Verify amdn_delivery_executor has zero table privileges on amdn_identity.*, and retention/immutability triggers hold.
        var alice = await SeedMemberAsync("alice-trg");
        var bob = await SeedMemberAsync("bob-trg");
        await GrantAllMessagingActionsAsync(alice.Postman);
        await using var msgPool = MessagingPool();
        await using var delPool = DeliveryPool();
        var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(32));
        var envId = (await new MessagingStore(msgPool).SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "trg-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy)).Accepted!.EnvelopeId;
        var delStore = new DeliveryStore(delPool);
        var job = Assert.Single(await delStore.ClaimPendingOutboxAsync(100), e => e.EnvelopeId == envId);
        var deliveryId = (await delStore.DeliverToInboxAsync(job.EventId, job.SenderTenantId, job.EnvelopeId,
            job.RecipientTenantId, job.RecipientUserId, job.RecipientDeviceId, job.RecipientKeyId)).DeliveryId!.Value;

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='amdn_identity' AND c.relkind IN ('r','p','v','m','f')
                  AND (has_table_privilege('amdn_delivery_executor',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                    OR has_any_column_privilege('amdn_delivery_executor',c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
                """));

            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.inbox_deliveries SET ciphertext=decode('00','hex') WHERE delivery_id=@d", ("d", deliveryId));
            await AssertCheckViolationAsync(owner, "UPDATE amdn_messaging.inbox_deliveries SET state='DEVICE_ACKED', state_version=3 WHERE delivery_id=@d", ("d", deliveryId));
            await AssertCheckViolationAsync(owner, "DELETE FROM amdn_messaging.inbox_deliveries WHERE delivery_id=@d", ("d", deliveryId));
            await AssertSqlStateAsync(owner, "TRUNCATE amdn_messaging.inbox_deliveries", "0A000");
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.inbox_deliveries CASCADE");
            await AssertCheckViolationAsync(owner, "DELETE FROM amdn_messaging.processed_events WHERE event_id=@ev", ("ev", job.EventId));
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.processed_events");
            await AssertCheckViolationAsync(owner, "TRUNCATE amdn_messaging.delivery_receipts");
        }
    }

    private async Task<SeededMember> SeedMemberAsync(string label)
    {
        await using var provisioning = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(provisioning);
        var subject = $"{label}-{Guid.NewGuid():N}";
        var postman = await provisioner.EnsureMemberAsync(await provisioner.CreateTenantAsync(), Issuer, subject);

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

    private async Task GrantAllMessagingActionsAsync(PersonalPostman postman)
    {
        var expiry = DateTimeOffset.UtcNow.AddHours(1).ToUniversalTime();
        await using var owner = await OwnerAsync();
        foreach (var action in new[] { "message.send", "message.status", "directory.resolve" })
        {
            await SqlAsync(owner, """
                INSERT INTO amdn_messaging.messaging_grants(tenant_id,user_id,postman_id,action,status,expires_at)
                VALUES(@t,@u,@p,@a,'active',@exp)
                """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", action), ("exp", expiry));
        }
    }

    private async Task<InboxDeliveryResult> DeliverWhileHoldingLockPastExpiryAsync(
        DeliveryStore delivery,
        PendingOutboxEvent job,
        string lockSql,
        params (string Name, object Value)[] parameters)
    {
        await using var blocker = await OwnerAsync();
        await using var monitor = await OwnerAsync();
        var expiresAt = (DateTime)(await SqlAsync(monitor,
            "SELECT expires_at FROM amdn_messaging.envelopes WHERE tenant_id=@t AND envelope_id=@e",
            ("t", job.SenderTenantId), ("e", job.EnvelopeId)))!;
        var blockerPid = (int)(await SqlAsync(blocker, "SELECT pg_backend_pid()"))!;

        await using var tx = await blocker.BeginTransactionAsync();
        await using (var lockCommand = new NpgsqlCommand(lockSql, blocker, tx))
        {
            foreach (var (name, value) in parameters) lockCommand.Parameters.AddWithValue(name, value);
            await lockCommand.ExecuteNonQueryAsync();
        }

        var deliveryTask = delivery.DeliverToInboxAsync(
            job.EventId, job.SenderTenantId, job.EnvelopeId,
            job.RecipientTenantId, job.RecipientUserId, job.RecipientDeviceId, job.RecipientKeyId);

        var blocked = false;
        var waitLimit = DateTimeOffset.UtcNow.AddSeconds(10);
        while (!blocked && DateTimeOffset.UtcNow < waitLimit && !deliveryTask.IsCompleted)
        {
            blocked = (bool)(await SqlAsync(monitor,
                "SELECT EXISTS (SELECT 1 FROM pg_locks l WHERE NOT l.granted AND @pid = ANY(pg_blocking_pids(l.pid)))",
                ("pid", blockerPid)))!;
            if (!blocked) await Task.Delay(20);
        }

        while (!(bool)(await SqlAsync(monitor, "SELECT clock_timestamp() >= @exp + interval '100 milliseconds'", ("exp", expiresAt)))!)
            await Task.Delay(50);

        await tx.CommitAsync();
        var result = await deliveryTask;
        Assert.True(blocked);
        return result;
    }

    private static byte[] BuildSubmissionBody(
        Guid clientMessageId, Guid conversationId, string recipientAddress, Guid expectedDeviceId, Guid expectedKeyId, byte[] ciphertextBytes, TimeSpan? ttl = null)
    {
        var now = DateTimeOffset.UtcNow;
        return JsonSerializer.SerializeToUtf8Bytes(new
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
            expires_at = (now + (ttl ?? TimeSpan.FromHours(1))).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            payload = new
            {
                content_type = EnvelopeValidationPolicy.ContentType,
                encryption_profile = CandidateProfile,
                ciphertext = MessageSubmissionParser.EncodeBase64Url(ciphertextBytes)
            }
        });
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

    private async Task<NpgsqlConnection> OwnerAsync()
    {
        var connection = new NpgsqlConnection(_state.IdentityConnection("migrator"));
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

    private static async Task AssertInsufficientPrivilegeAsync(NpgsqlConnection connection, string sql)
    {
        var exception = await Assert.ThrowsAsync<PostgresException>(() => SqlAsync(connection, sql));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, exception.SqlState);
    }

    private static async Task AssertCheckViolationAsync(NpgsqlConnection connection, string sql, params (string Name, object Value)[] parameters) =>
        await AssertSqlStateAsync(connection, sql, PostgresErrorCodes.CheckViolation, parameters);

    private static async Task AssertSqlStateAsync(NpgsqlConnection connection, string sql, string expectedState, params (string Name, object Value)[] parameters)
    {
        var exception = await Assert.ThrowsAsync<PostgresException>(() => SqlAsync(connection, sql, parameters));
        Assert.Equal(expectedState, exception.SqlState);
    }
}
