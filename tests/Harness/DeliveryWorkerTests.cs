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
using AMDN.Workers;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;
using NATS.Net;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F3.2 real PostgreSQL 18 + NATS JetStream worker relay and inbox delivery tests.
public sealed class DeliveryWorkerTests
{
    private const string Issuer = "https://delivery-workers.invalid";
    private const string Rp = "delivery-workers.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private static readonly EnvelopeValidationPolicy CandidatePolicy = new([CandidateProfile]);
    private RunState _state = RunState.Load();

    private sealed record SeededMember(
        PersonalPostman Postman,
        string Subject,
        Guid DeviceId,
        Guid KeyId,
        string Address);

    private static ClaimsPrincipal Caller(string subject) =>
        new(new ClaimsIdentity([new("iss", Issuer), new("sub", subject)], IdentityAuthentication.Scheme));

    [Fact]
    public async Task OutboxRelayAndJetStreamConsumerDeliverTwoTenantEnvelopeWithoutCiphertextOnBroker()
    {
        var alice = await SeedMemberAsync("alice-wkr");
        var bob = await SeedMemberAsync("bob-wkr");
        await GrantAllMessagingActionsAsync(alice.Postman);

        // Seal a plaintext canary with AEAD before submission.
        var canary = "WORKER-CANARY-" + Guid.NewGuid().ToString("N");
        var aesKey = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var pt = Encoding.UTF8.GetBytes(canary);
        var ct = new byte[pt.Length];
        var tag = new byte[16];
        using (var gcm = new AesGcm(aesKey, 16))
            gcm.Encrypt(nonce, pt, ct, tag);
        var sealedPayload = new byte[nonce.Length + tag.Length + ct.Length];
        nonce.CopyTo(sealedPayload, 0);
        tag.CopyTo(sealedPayload, nonce.Length);
        ct.CopyTo(sealedPayload, nonce.Length + tag.Length);

        await using var msgPool = MessagingDatabase.Pool(_state.IdentityConnection("messaging"), 1);
        var messaging = new MessagingStore(msgPool);
        var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, sealedPayload);
        var submitted = await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "wkr-e2e-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy);
        Assert.Equal(202, submitted.StatusCode);
        var envelopeId = submitted.Accepted!.EnvelopeId;

        var streamName = "F32_" + Guid.NewGuid().ToString("N").ToUpperInvariant();
        var subjectName = "amdn.delivery." + Guid.NewGuid().ToString("N");
        var consumerName = "worker_" + Guid.NewGuid().ToString("N");

        using var host = BuildWorkerHost(_state, streamName, subjectName, consumerName);
        await host.StartAsync();
        try
        {
            // Poll sender status until the background workers relay and store into recipient inbox.
            var deadline = DateTimeOffset.UtcNow.AddSeconds(15);
            MessageStatusProjection? status = null;
            while (DateTimeOffset.UtcNow < deadline)
            {
                var read = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId);
                Assert.Equal(200, read.StatusCode);
                status = read.Status!;
                if (status.State == DeliveryState.InboxStored) break;
                await Task.Delay(100);
            }
            Assert.NotNull(status);
            Assert.Equal(DeliveryState.InboxStored, status.State);
            Assert.False(status.Delivered);
            Assert.Equal(DeliveryFailureReason.None, status.Reason);
        }
        finally
        {
            await host.StopAsync();
        }

        // Verify every JetStream broker payload contains ONLY UUIDs (zero ciphertext and zero plaintext canary),
        // and confirm our exact envelopeId crossed the broker.
        await using (var broker = _state.Broker())
        {
            var js = broker.CreateJetStreamContext();
            var stream = await js.GetStreamAsync(streamName);
            var matchedTarget = false;
            var ciphertextEncoded = MessageSubmissionParser.EncodeBase64Url(sealedPayload);
            for (ulong seq = 1; seq <= stream.Info.State.LastSeq; seq++)
            {
                var msg = await stream.GetAsync(new StreamMsgGetRequest { Seq = seq });
                var brokerBytes = msg.Message.Data.Span;
                Assert.False(brokerBytes.IsEmpty);
                var rawBrokerText = Encoding.UTF8.GetString(brokerBytes);
                Assert.True(DeliveryBrokerJob.TryParse(brokerBytes, out var parsedJob));
                Assert.DoesNotContain(canary, rawBrokerText, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(ciphertextEncoded, rawBrokerText, StringComparison.Ordinal);
                if (parsedJob!.EnvelopeId == envelopeId) matchedTarget = true;
            }
            Assert.True(matchedTarget);
        }

        // Verify PostgreSQL outbox is published, inbox has byte-identical ciphertext, and decryption recovers canary.
        await using var owner = await OwnerAsync();
        Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.outbox_events WHERE envelope_id=@e AND status='published'", ("e", envelopeId)));
        Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.inbox_deliveries WHERE tenant_id=@t AND envelope_id=@e AND state='INBOX_STORED'", ("t", bob.Postman.TenantId), ("e", envelopeId)));
        Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.processed_events WHERE envelope_id=@e AND outcome='inbox_stored'", ("e", envelopeId)));
        var storedCipher = (byte[])(await SqlAsync(owner, "SELECT ciphertext FROM amdn_messaging.inbox_deliveries WHERE envelope_id=@e", ("e", envelopeId)))!;
        Assert.Equal(sealedPayload, storedCipher);
        var decrypted = new byte[storedCipher.Length - 28];
        using (var gcm = new AesGcm(aesKey, 16))
            gcm.Decrypt(storedCipher.AsSpan(0, 12), storedCipher.AsSpan(28), storedCipher.AsSpan(12, 16), decrypted);
        Assert.Equal(canary, Encoding.UTF8.GetString(decrypted));
    }

    [Fact]
    public async Task DuplicateBrokerPublishForgedJobAndMalformedMessageAreHandledSafely()
    {
        var alice = await SeedMemberAsync("alice-dup");
        var bob = await SeedMemberAsync("bob-dup");
        await GrantAllMessagingActionsAsync(alice.Postman);

        await using var msgPool = MessagingDatabase.Pool(_state.IdentityConnection("messaging"), 1);
        var messaging = new MessagingStore(msgPool);
        var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, RandomNumberGenerator.GetBytes(48));
        var envelopeId = (await messaging.SubmitAsync(Caller(alice.Subject), alice.Postman.TenantId, "wkr-dup-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy)).Accepted!.EnvelopeId;

        var streamName = "F32DUP_" + Guid.NewGuid().ToString("N").ToUpperInvariant();
        var subjectName = "amdn.delivery.dup." + Guid.NewGuid().ToString("N");
        var consumerName = "worker_dup_" + Guid.NewGuid().ToString("N");

        // Build runtime directly (without starting background loops) for deterministic sequence assertions.
        await using var runtime = CreateRuntime(_state, streamName, subjectName, consumerName);
        var consumer = await runtime.EnsureTopologyAsync(CancellationToken.None);
        Assert.Equal(runtime.Settings.BatchSize, consumer.Info.Config.MaxAckPending);
        var relay = new OutboxRelayProcessor(runtime);
        var inboxProcessor = new InboxDeliveryProcessor(runtime);

        // Relay all pending outbox rows (including our newly created envelope) -> ACCEPTED -> QUEUED.
        var relayedTotal = 0;
        while (true)
        {
            var batch = await relay.RelayBatchAsync();
            relayedTotal += batch;
            if (batch == 0) break;
        }
        Assert.True(relayedTotal >= 1);

        var js = runtime.Broker.CreateJetStreamContext();
        Guid eventId;
        await using (var owner = await OwnerAsync())
            eventId = (Guid)(await SqlAsync(owner, "SELECT event_id FROM amdn_messaging.outbox_events WHERE envelope_id=@e", ("e", envelopeId)))!;

        var validJob = new DeliveryBrokerJob(eventId, alice.Postman.TenantId, envelopeId, bob.Postman.TenantId, bob.Postman.UserId, bob.DeviceId, bob.KeyId);
        var forgedJob = validJob with { RecipientUserId = Guid.NewGuid() };

        // Publish duplicate without MsgId dedup header, forged job, and malformed poison payload.
        (await js.PublishAsync(subjectName, validJob.SerializeUtf8())).EnsureSuccess();
        (await js.PublishAsync(subjectName, forgedJob.SerializeUtf8())).EnsureSuccess();
        (await js.PublishAsync(subjectName, "{not-valid-json"u8.ToArray())).EnsureSuccess();

        var outcomes = new List<string>();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        for (var i = 0; i < relayedTotal + 3; i++)
        {
            var next = await consumer.NextAsync<byte[]>(opts: new NatsJSNextOpts { Expires = TimeSpan.FromSeconds(5) }, cancellationToken: deadline.Token);
            Assert.NotNull(next);
            outcomes.Add(await inboxProcessor.ProcessMessageAsync(next, deadline.Token));
        }

        Assert.True(outcomes.Count(o => o == "inbox_stored") >= 2);
        Assert.Contains("conflict", outcomes);
        Assert.Contains("malformed", outcomes);

        // Exact 1 inbox row, 1 processed_events row, envelope INBOX_STORED, delivered == false.
        await using (var owner = await OwnerAsync())
        {
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.inbox_deliveries WHERE envelope_id=@e", ("e", envelopeId)));
            Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.processed_events WHERE event_id=@ev", ("ev", eventId)));
        }
        var status = (await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId)).Status!;
        Assert.Equal(DeliveryState.InboxStored, status.State);
        Assert.False(status.Delivered);
    }

    [Fact]
    public async Task OutboxRelayAndJetStreamDeliveryRecoverAfterPostgresAndNatsRestart()
    {
        var alice = await SeedMemberAsync("alice-rst");
        var bob = await SeedMemberAsync("bob-rst");
        await GrantAllMessagingActionsAsync(alice.Postman);

        var ciphertext = RandomNumberGenerator.GetBytes(64);
        Guid envelopeId;
        await using (var msgPool = MessagingDatabase.Pool(_state.IdentityConnection("messaging"), 1))
        {
            var body = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, ciphertext);
            envelopeId = (await new MessagingStore(msgPool).SubmitAsync(
                Caller(alice.Subject), alice.Postman.TenantId, "wkr-rst-" + Guid.NewGuid().ToString("N"), body, CandidatePolicy)).Accepted!.EnvelopeId;
        }

        var streamName = "F32RST_" + Guid.NewGuid().ToString("N").ToUpperInvariant();
        var subjectName = "amdn.delivery.rst." + Guid.NewGuid().ToString("N");
        var consumerName = "worker_rst_" + Guid.NewGuid().ToString("N");

        // Publish outbox event to JetStream file store (QUEUED) without consuming yet.
        await using (var preRestart = CreateRuntime(_state, streamName, subjectName, consumerName))
        {
            await preRestart.EnsureTopologyAsync(CancellationToken.None);
            var preRelay = new OutboxRelayProcessor(preRestart);
            var total = 0;
            while (true)
            {
                var batch = await preRelay.RelayBatchAsync();
                total += batch;
                if (batch == 0) break;
            }
            Assert.True(total >= 1);
        }

        // SIGKILL and restart both PostgreSQL and NATS containers.
        _state = await _state.CrashAndRestart(_state.PostgresContainer);
        _state = await _state.CrashAndRestart(_state.NatsContainer);
        await WaitForPostgresAsync(_state);

        // Start a fresh worker host on the restarted endpoints and confirm durable delivery into inbox.
        using var recoveredHost = BuildWorkerHost(_state, streamName, subjectName, consumerName);
        await recoveredHost.StartAsync();
        try
        {
            await using var msgPool = MessagingDatabase.Pool(_state.IdentityConnection("messaging"), 1);
            var messaging = new MessagingStore(msgPool);
            var deadline = DateTimeOffset.UtcNow.AddSeconds(20);
            MessageStatusProjection? status = null;
            while (DateTimeOffset.UtcNow < deadline)
            {
                var read = await messaging.ReadStatusAsync(Caller(alice.Subject), alice.Postman.TenantId, envelopeId);
                Assert.Equal(200, read.StatusCode);
                status = read.Status!;
                if (status.State == DeliveryState.InboxStored) break;
                await Task.Delay(150);
            }
            Assert.NotNull(status);
            Assert.Equal(DeliveryState.InboxStored, status.State);
            Assert.False(status.Delivered);
        }
        finally
        {
            await recoveredHost.StopAsync();
        }

        await using var owner = await OwnerAsync();
        var storedCipher = (byte[])(await SqlAsync(owner, "SELECT ciphertext FROM amdn_messaging.inbox_deliveries WHERE envelope_id=@e", ("e", envelopeId)))!;
        Assert.Equal(ciphertext, storedCipher);
    }

    private static IHost BuildWorkerHost(RunState state, string stream, string subject, string consumer)
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = "Testing" });
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(WorkerConfig(state, stream, subject, consumer));
        DeliveryWorkerHost.Configure(builder);
        return builder.Build();
    }

    private static DeliveryWorkerRuntime CreateRuntime(RunState state, string stream, string subject, string consumer)
    {
        var settings = new DeliveryWorkerSettings
        {
            Enabled = true,
            DatabaseConnectionString = state.IdentityConnection("delivery"),
            MaximumPoolSize = 2,
            NatsUrl = $"nats://127.0.0.1:{state.NatsPort}",
            NatsAuthToken = state.NatsToken,
            StreamName = stream,
            SubjectName = subject,
            ConsumerName = consumer,
            BatchSize = 20,
            PollIntervalMs = 50,
            MaxDeliverAttempts = 5,
            AckWaitSeconds = 5
        };
        return new DeliveryWorkerRuntime(Microsoft.Extensions.Options.Options.Create(settings));
    }

    private static Dictionary<string, string?> WorkerConfig(RunState state, string stream, string subject, string consumer) => new()
    {
        ["DeliveryWorkers:Enabled"] = "true",
        ["DeliveryWorkers:DatabaseConnectionString"] = state.IdentityConnection("delivery"),
        ["DeliveryWorkers:MaximumPoolSize"] = "2",
        ["DeliveryWorkers:NatsUrl"] = $"nats://127.0.0.1:{state.NatsPort}",
        ["DeliveryWorkers:NatsAuthToken"] = state.NatsToken,
        ["DeliveryWorkers:StreamName"] = stream,
        ["DeliveryWorkers:SubjectName"] = subject,
        ["DeliveryWorkers:ConsumerName"] = consumer,
        ["DeliveryWorkers:BatchSize"] = "20",
        ["DeliveryWorkers:PollIntervalMs"] = "50",
        ["DeliveryWorkers:MaxDeliverAttempts"] = "5",
        ["DeliveryWorkers:AckWaitSeconds"] = "5"
    };

    private static async Task WaitForPostgresAsync(RunState state)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
        while (true)
        {
            try
            {
                await using var pool = DeliveryDatabase.Pool(state.IdentityConnection("delivery"), 1);
                await using var conn = await pool.OpenConnectionAsync();
                return;
            }
            catch (NpgsqlException) when (DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(200);
            }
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

    private static byte[] BuildSubmissionBody(
        Guid clientMessageId, Guid conversationId, string recipientAddress, Guid expectedDeviceId, Guid expectedKeyId, byte[] ciphertextBytes)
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
            expires_at = now.AddHours(1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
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
}
