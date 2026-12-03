using System.Collections.Concurrent;
using System.Diagnostics;
using System.Formats.Cbor;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AMDN.Identity.Membership;
using AMDN.Infrastructure.Identity;
using AMDN.Infrastructure.Messaging;
using AMDN.Integration.Tests;
using AMDN.Messaging.Envelopes;
using AMDN.Workers;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Net;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F3.5 two-tenant exit-gate acceptance combining real ts-mls 1.6.4 candidate client crypto,
// Gateway Kestrel HTTPS (/v1/directory, /v1/messages, /v1/inbox, /v1/deliveries/{id}/ack,
// /v1/messages/{id}/status), opt-in AMDN.Workers (OutboxRelayWorker, InboxDeliveryWorker,
// ExpirySweepWorker), PostgreSQL 18 + NATS JetStream SIGKILL recovery, and a zero-plaintext
// audit across PostgreSQL, JetStream, audit tables, Gateway logs and Worker logs.
// Keeps F0 approvals, Proposed ADRs, E01-E06, A01-A07, P01-P03 and N01/N02 explicitly open.
public sealed class F3ExitGateAcceptanceTests(OidcFixture oidc) : IClassFixture<OidcFixture>
{
    private const string Rp = "f3-exit-gate.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private RunState _state = RunState.Load();

    [Fact]
    public async Task TwoTenantMlsGatewayWorkersInboxAckExpiryAndZeroPlaintextEndToEnd()
    {
        var gatewayLogs = new LogCaptureProvider();
        var workerLogs = new LogCaptureProvider();
        await using var probe = NodeMlsProbe.Start();

        // 1. Provision Alice (Tenant A) and Bob (Tenant B) with real active devices and ts-mls 1.6.4 KeyPackages.
        var (alicePostman, aliceSubject, aliceDeviceId) = await SeedOwnerWithActiveDeviceAsync("alice-f3");
        var (bobPostman, bobSubject, bobDeviceId) = await SeedOwnerWithActiveDeviceAsync("bob-f3");
        var aliceAddress = $"alice.{Guid.NewGuid():N}@tenant-a.example";
        var bobAddress = $"bob.{Guid.NewGuid():N}@tenant-b.example";

        var aliceCreated = await probe.CallAsync(new
        {
            op = "create",
            name = "alice",
            tenantId = alicePostman.TenantId.ToString("D"),
            userId = alicePostman.UserId.ToString("D"),
            postmanId = alicePostman.PostmanId.ToString("D"),
            deviceId = aliceDeviceId.ToString("D"),
            address = aliceAddress
        });
        var bobCreated = await probe.CallAsync(new
        {
            op = "create",
            name = "bob",
            tenantId = bobPostman.TenantId.ToString("D"),
            userId = bobPostman.UserId.ToString("D"),
            postmanId = bobPostman.PostmanId.ToString("D"),
            deviceId = bobDeviceId.ToString("D"),
            address = bobAddress
        });

        var alicePubBytes = DecodeBase64Url(aliceCreated.GetProperty("public_key_package").GetString()!);
        var bobPubBytes = DecodeBase64Url(bobCreated.GetProperty("public_key_package").GetString()!);
        var aliceFp = aliceCreated.GetProperty("fingerprint_hex").GetString()!;
        var bobFp = bobCreated.GetProperty("fingerprint_hex").GetString()!;

        var (aliceKeyId, aliceDbFp) = await SeedMessagingKeyAndAddressAsync(alicePostman, aliceDeviceId, alicePubBytes, aliceAddress);
        var (bobKeyId, bobDbFp) = await SeedMessagingKeyAndAddressAsync(bobPostman, bobDeviceId, bobPubBytes, bobAddress);
        Assert.Equal(aliceFp, aliceDbFp);
        Assert.Equal(bobFp, bobDbFp);
        await GrantAllMessagingActionsAsync(alicePostman);
        await GrantAllMessagingActionsAsync(bobPostman);

        // 2. Start real Gateway HTTPS + opt-in Workers host (OutboxRelayWorker, InboxDeliveryWorker, ExpirySweepWorker).
        var suffix = Guid.NewGuid().ToString("N")[..12];
        var streamName = $"F3EXIT_{suffix.ToUpperInvariant()}";
        var subjectName = $"amdn.f3exit.{suffix}";
        var consumerName = $"f3exit_{suffix}";

        await using var gateway = CreateGateway(_state, gatewayLogs);
        using var client = oidc.Client(gateway);
        using var workers = BuildWorkerHost(_state, streamName, subjectName, consumerName, workerLogs);
        await workers.StartAsync();

        Guid env1Id;
        Guid env2Id;
        Guid envReplyId;
        Guid envExpiredId;
        var canary1 = "F3-EXIT-CANARY-1-" + Guid.NewGuid().ToString("N");
        var canary2 = "F3-EXIT-CANARY-2-" + Guid.NewGuid().ToString("N");
        var canaryReply = "F3-EXIT-REPLY-" + Guid.NewGuid().ToString("N");
        var canaryExpired = "F3-EXIT-EXPIRED-" + Guid.NewGuid().ToString("N");

        try
        {
            // 3. Alice resolves Bob via HTTPS directory, verifies Bob's fingerprint out of band, and seals 2 MLS messages.
            var bobDirEntry = await GetDirectoryOkAsync(client, aliceSubject, alicePostman.TenantId, bobAddress);
            Assert.Equal(bobDeviceId, bobDirEntry.GetProperty("device_id").GetGuid());
            Assert.Equal(bobKeyId, bobDirEntry.GetProperty("key_id").GetGuid());
            await probe.CallAsync(new { op = "trust", name = "alice", address = bobAddress, fingerprintHex = bobFp });

            var convId = Guid.NewGuid().ToString("D");
            var createdAt = FormatMicrosUtc(DateTimeOffset.UtcNow);
            var expiresAt = FormatMicrosUtc(DateTimeOffset.UtcNow.AddHours(1));

            var sealed1 = await probe.CallAsync(new
            {
                op = "seal_first",
                name = "alice",
                expectedRecipientAddress = bobAddress,
                recipientEntry = bobDirEntry,
                conversationId = convId,
                clientMessageId = Guid.NewGuid().ToString("D"),
                plaintext = canary1,
                createdAt,
                expiresAt
            });
            env1Id = await SubmitMessageOkAsync(client, aliceSubject, alicePostman.TenantId,
                "f3-e2e-1-" + Guid.NewGuid().ToString("N"),
                JsonSerializer.SerializeToUtf8Bytes(sealed1.GetProperty("envelope")));

            var sealed2 = await probe.CallAsync(new
            {
                op = "seal_followup",
                name = "alice",
                expectedRecipientAddress = bobAddress,
                recipientEntry = bobDirEntry,
                conversationId = convId,
                clientMessageId = Guid.NewGuid().ToString("D"),
                plaintext = canary2,
                createdAt,
                expiresAt
            });
            env2Id = await SubmitMessageOkAsync(client, aliceSubject, alicePostman.TenantId,
                "f3-e2e-2-" + Guid.NewGuid().ToString("N"),
                JsonSerializer.SerializeToUtf8Bytes(sealed2.GetProperty("envelope")));

            // 4. Wait for live OutboxRelayWorker + InboxDeliveryWorker to deliver both via NATS JetStream -> INBOX_STORED.
            await WaitForStatusAsync(client, aliceSubject, alicePostman.TenantId, env1Id, "INBOX_STORED", delivered: false);
            await WaitForStatusAsync(client, aliceSubject, alicePostman.TenantId, env2Id, "INBOX_STORED", delivered: false);

            // 5. Bob paginates GET /v1/inbox over HTTPS (limit=1 + bound AEAD cursor), decrypts offline with ts-mls 1.6.4,
            //    and acknowledges durable sealed storage via POST /v1/deliveries/{id}/ack.
            var aliceDirEntry = await GetDirectoryOkAsync(client, bobSubject, bobPostman.TenantId, aliceAddress);
            Assert.Equal(aliceKeyId, aliceDirEntry.GetProperty("key_id").GetGuid());
            await probe.CallAsync(new { op = "trust", name = "bob", address = aliceAddress, fingerprintHex = aliceFp });

            var (bobItems, bobPages, bobCursors) = await DrainInboxAsync(client, bobSubject, bobPostman.TenantId, limit: 1);
            Assert.Equal(2, bobPages);
            Assert.False(string.IsNullOrWhiteSpace(Assert.Single(bobCursors)));
            Assert.Equal(2, bobItems.Count);
            Assert.Equal(env1Id, bobItems[0].GetProperty("envelope").GetProperty("envelope_id").GetGuid());
            Assert.Equal(env2Id, bobItems[1].GetProperty("envelope").GetProperty("envelope_id").GetGuid());

            var opened1 = await OpenInboxItemAsync(probe, "bob", aliceAddress, aliceDirEntry, bobItems[0]);
            var opened2 = await OpenInboxItemAsync(probe, "bob", aliceAddress, aliceDirEntry, bobItems[1]);
            Assert.Equal(canary1, opened1);
            Assert.Equal(canary2, opened2);

            var del1Id = bobItems[0].GetProperty("delivery_id").GetGuid();
            var del2Id = bobItems[1].GetProperty("delivery_id").GetGuid();
            var rcpt1 = await AckDeliveryOkAsync(client, bobSubject, bobPostman.TenantId, del1Id, bobDeviceId);
            var rcpt1Dup = await AckDeliveryOkAsync(client, bobSubject, bobPostman.TenantId, del1Id, bobDeviceId);
            Assert.Equal(rcpt1.GetProperty("receipt_id").GetGuid(), rcpt1Dup.GetProperty("receipt_id").GetGuid());
            Assert.Equal(rcpt1.GetProperty("received_at").GetString(), rcpt1Dup.GetProperty("received_at").GetString());
            _ = await AckDeliveryOkAsync(client, bobSubject, bobPostman.TenantId, del2Id, bobDeviceId);

            // 6. Sender Alice sees DEVICE_ACKED (delivered: true) on GET /v1/messages/{id}/status for both envelopes!
            await AssertStatusAsync(client, aliceSubject, alicePostman.TenantId, env1Id, "DEVICE_ACKED", delivered: true, "none");
            await AssertStatusAsync(client, aliceSubject, alicePostman.TenantId, env2Id, "DEVICE_ACKED", delivered: true, "none");

            // 7. Reverse-direction MLS reply (Bob Tenant B -> Alice Tenant A) across full Gateway + Workers + Inbox + Ack loop.
            var sealedReply = await probe.CallAsync(new
            {
                op = "seal_followup",
                name = "bob",
                expectedRecipientAddress = aliceAddress,
                recipientEntry = aliceDirEntry,
                conversationId = convId,
                clientMessageId = Guid.NewGuid().ToString("D"),
                plaintext = canaryReply,
                createdAt = FormatMicrosUtc(DateTimeOffset.UtcNow),
                expiresAt
            });
            envReplyId = await SubmitMessageOkAsync(client, bobSubject, bobPostman.TenantId,
                "f3-e2e-reply-" + Guid.NewGuid().ToString("N"),
                JsonSerializer.SerializeToUtf8Bytes(sealedReply.GetProperty("envelope")));

            await WaitForStatusAsync(client, bobSubject, bobPostman.TenantId, envReplyId, "INBOX_STORED", delivered: false);
            var (aliceItems, alicePages, _) = await DrainInboxAsync(client, aliceSubject, alicePostman.TenantId, limit: 10);
            Assert.Equal(1, alicePages);
            var replyItem = Assert.Single(aliceItems, i => i.GetProperty("envelope").GetProperty("envelope_id").GetGuid() == envReplyId);
            var openedReply = await OpenInboxItemAsync(probe, "alice", bobAddress, bobDirEntry, replyItem);
            Assert.Equal(canaryReply, openedReply);

            var replyDelId = replyItem.GetProperty("delivery_id").GetGuid();
            _ = await AckDeliveryOkAsync(client, aliceSubject, alicePostman.TenantId, replyDelId, aliceDeviceId);
            await AssertStatusAsync(client, bobSubject, bobPostman.TenantId, envReplyId, "DEVICE_ACKED", delivered: true, "none");

            // 8. Unacknowledged short-TTL envelope is automatically swept to EXPIRED by live ExpirySweepWorker
            //    and subsequent late ack returns 409 Conflict.
            var shortExpiry = FormatMicrosUtc(DateTimeOffset.UtcNow.AddSeconds(5));
            var sealedExpired = await probe.CallAsync(new
            {
                op = "seal_followup",
                name = "alice",
                expectedRecipientAddress = bobAddress,
                recipientEntry = bobDirEntry,
                conversationId = convId,
                clientMessageId = Guid.NewGuid().ToString("D"),
                plaintext = canaryExpired,
                createdAt = FormatMicrosUtc(DateTimeOffset.UtcNow),
                expiresAt = shortExpiry
            });
            envExpiredId = await SubmitMessageOkAsync(client, aliceSubject, alicePostman.TenantId,
                "f3-e2e-exp-" + Guid.NewGuid().ToString("N"),
                JsonSerializer.SerializeToUtf8Bytes(sealedExpired.GetProperty("envelope")));

            await WaitForStatusAsync(client, aliceSubject, alicePostman.TenantId, envExpiredId, "INBOX_STORED", delivered: false);
            await WaitForStatusAsync(client, aliceSubject, alicePostman.TenantId, envExpiredId, "EXPIRED", delivered: false, expectedReason: "expired");

            await using (var owner = await OwnerAsync())
            {
                var maybeDelId = await SqlAsync(owner,
                    "SELECT delivery_id FROM amdn_messaging.inbox_deliveries WHERE envelope_id=@e", ("e", envExpiredId));
                var expDelId = Assert.IsType<Guid>(maybeDelId);
                using var lateAck = await SendHttpAsync(client, HttpMethod.Post,
                    $"/v1/deliveries/{expDelId:D}/ack?tenant_id={bobPostman.TenantId:D}",
                    Token(bobSubject, "delivery.ack"),
                    JsonSerializer.SerializeToUtf8Bytes(new { device_id = bobDeviceId.ToString("D"), receipt_kind = "device_stored" }));
                Assert.Equal(HttpStatusCode.Conflict, lateAck.StatusCode);
            }
        }
        finally
        {
            await workers.StopAsync();
        }

        // 9. F3 EXIT GATE ZERO-PLAINTEXT AUDIT across PostgreSQL (all 7 messaging + 3 audit tables),
        //    NATS JetStream stream messages, Gateway logs and Worker logs.
        await AssertZeroPlaintextEverywhereAsync(
            _state,
            streamName,
            [canary1, canary2, canaryReply, canaryExpired],
            [env1Id, env2Id, envReplyId, envExpiredId],
            gatewayLogs.Snapshot(),
            workerLogs.Snapshot());
    }

    [Fact]
    public async Task TwoTenantMlsEndToEndRecoversCleanlyAcrossPostgresAndNatsSigkill()
    {
        var gatewayLogs = new LogCaptureProvider();
        var workerLogs = new LogCaptureProvider();
        await using var probe = NodeMlsProbe.Start();

        var (alicePostman, aliceSubject, aliceDeviceId) = await SeedOwnerWithActiveDeviceAsync("alice-f3rst");
        var (bobPostman, bobSubject, bobDeviceId) = await SeedOwnerWithActiveDeviceAsync("bob-f3rst");
        var aliceAddress = $"alice.rst.{Guid.NewGuid():N}@tenant-a.example";
        var bobAddress = $"bob.rst.{Guid.NewGuid():N}@tenant-b.example";

        var aliceCreated = await probe.CallAsync(new
        {
            op = "create",
            name = "alice",
            tenantId = alicePostman.TenantId.ToString("D"),
            userId = alicePostman.UserId.ToString("D"),
            postmanId = alicePostman.PostmanId.ToString("D"),
            deviceId = aliceDeviceId.ToString("D"),
            address = aliceAddress
        });
        var bobCreated = await probe.CallAsync(new
        {
            op = "create",
            name = "bob",
            tenantId = bobPostman.TenantId.ToString("D"),
            userId = bobPostman.UserId.ToString("D"),
            postmanId = bobPostman.PostmanId.ToString("D"),
            deviceId = bobDeviceId.ToString("D"),
            address = bobAddress
        });

        var alicePubBytes = DecodeBase64Url(aliceCreated.GetProperty("public_key_package").GetString()!);
        var bobPubBytes = DecodeBase64Url(bobCreated.GetProperty("public_key_package").GetString()!);
        var aliceFp = aliceCreated.GetProperty("fingerprint_hex").GetString()!;
        var bobFp = bobCreated.GetProperty("fingerprint_hex").GetString()!;

        _ = await SeedMessagingKeyAndAddressAsync(alicePostman, aliceDeviceId, alicePubBytes, aliceAddress);
        _ = await SeedMessagingKeyAndAddressAsync(bobPostman, bobDeviceId, bobPubBytes, bobAddress);
        await GrantAllMessagingActionsAsync(alicePostman);
        await GrantAllMessagingActionsAsync(bobPostman);

        var suffix = Guid.NewGuid().ToString("N")[..12];
        var streamName = $"F3RST_{suffix.ToUpperInvariant()}";
        var subjectName = $"amdn.f3rst.{suffix}";
        var consumerName = $"f3rst_{suffix}";
        var canaryCrash = "F3-SIGKILL-CANARY-" + Guid.NewGuid().ToString("N");
        Guid envId;
        JsonElement aliceDirEntry;

        // Phase 1: Alice submits real ts-mls 1.6.4 envelope over HTTPS and OutboxRelayProcessor publishes it to JetStream (QUEUED).
        await using (var preGateway = CreateGateway(_state, gatewayLogs))
        using (var preClient = oidc.Client(preGateway))
        {
            var bobDirEntry = await GetDirectoryOkAsync(preClient, aliceSubject, alicePostman.TenantId, bobAddress);
            aliceDirEntry = await GetDirectoryOkAsync(preClient, bobSubject, bobPostman.TenantId, aliceAddress);
            await probe.CallAsync(new { op = "trust", name = "alice", address = bobAddress, fingerprintHex = bobFp });
            await probe.CallAsync(new { op = "trust", name = "bob", address = aliceAddress, fingerprintHex = aliceFp });

            var sealedMsg = await probe.CallAsync(new
            {
                op = "seal_first",
                name = "alice",
                expectedRecipientAddress = bobAddress,
                recipientEntry = bobDirEntry,
                conversationId = Guid.NewGuid().ToString("D"),
                clientMessageId = Guid.NewGuid().ToString("D"),
                plaintext = canaryCrash,
                createdAt = FormatMicrosUtc(DateTimeOffset.UtcNow),
                expiresAt = FormatMicrosUtc(DateTimeOffset.UtcNow.AddHours(1))
            });
            envId = await SubmitMessageOkAsync(preClient, aliceSubject, alicePostman.TenantId,
                "f3-rst-" + Guid.NewGuid().ToString("N"),
                JsonSerializer.SerializeToUtf8Bytes(sealedMsg.GetProperty("envelope")));

            // Relay pending outbox rows to JetStream file store without consuming yet.
            await using (var preRuntime = CreateRuntime(_state, streamName, subjectName, consumerName))
            {
                await preRuntime.EnsureTopologyAsync(CancellationToken.None);
                var relay = new OutboxRelayProcessor(preRuntime);
                while (await relay.RelayBatchAsync() > 0) { }
            }

            await AssertStatusAsync(preClient, aliceSubject, alicePostman.TenantId, envId, "QUEUED", delivered: false, "none");
        }

        await using (var owner = await OwnerAsync())
        {
            Assert.Equal("QUEUED", await SqlAsync(owner,
                "SELECT current_state FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", envId)));
            Assert.Equal("published", await SqlAsync(owner,
                "SELECT status FROM amdn_messaging.outbox_events WHERE envelope_id=@e", ("e", envId)));
            Assert.Equal(0L, await SqlAsync(owner,
                "SELECT count(*) FROM amdn_messaging.inbox_deliveries WHERE envelope_id=@e", ("e", envId)));
        }

        // Phase 2: SIGKILL and restart BOTH PostgreSQL 18 and NATS JetStream containers!
        _state = await _state.CrashAndRestart(_state.PostgresContainer);
        _state = await _state.CrashAndRestart(_state.NatsContainer);
        await WaitForPostgresAsync(_state);

        // Phase 3: Fresh Gateway + fresh Workers host recover the persisted JetStream job -> INBOX_STORED ->
        //          Bob fetches GET /v1/inbox, decrypts offline, acks via HTTPS, Alice observes DEVICE_ACKED!
        await using var postGateway = CreateGateway(_state, gatewayLogs);
        using var postClient = oidc.Client(postGateway);
        using var recoveredWorkers = BuildWorkerHost(_state, streamName, subjectName, consumerName, workerLogs);
        await recoveredWorkers.StartAsync();
        try
        {
            await WaitForStatusAsync(postClient, aliceSubject, alicePostman.TenantId, envId, "INBOX_STORED", delivered: false);

            var (bobItems, bobPages, _) = await DrainInboxAsync(postClient, bobSubject, bobPostman.TenantId, limit: 10);
            Assert.Equal(1, bobPages);
            var item = Assert.Single(bobItems, i => i.GetProperty("envelope").GetProperty("envelope_id").GetGuid() == envId);
            var decrypted = await OpenInboxItemAsync(probe, "bob", aliceAddress, aliceDirEntry, item);
            Assert.Equal(canaryCrash, decrypted);

            var delId = item.GetProperty("delivery_id").GetGuid();
            _ = await AckDeliveryOkAsync(postClient, bobSubject, bobPostman.TenantId, delId, bobDeviceId);
            await AssertStatusAsync(postClient, aliceSubject, alicePostman.TenantId, envId, "DEVICE_ACKED", delivered: true, "none");
        }
        finally
        {
            await recoveredWorkers.StopAsync();
        }

        await AssertZeroPlaintextEverywhereAsync(
            _state,
            streamName,
            [canaryCrash],
            [envId],
            gatewayLogs.Snapshot(),
            workerLogs.Snapshot());
    }

    private async Task AssertZeroPlaintextEverywhereAsync(
        RunState state,
        string streamName,
        string[] canaries,
        Guid[] envelopeIds,
        string[] gatewayLogs,
        string[] workerLogs)
    {
        // Confirm both Gateway and Worker log capture observed real lifecycle/request activity (non-vacuous).
        Assert.NotEmpty(gatewayLogs);
        Assert.NotEmpty(workerLogs);

        // 1. Inspect every message on the NATS JetStream stream: strictly 7-UUID DeliveryBrokerJob, zero ciphertext/plaintext.
        var brokerPayloads = new List<string>();
        var seenEnvelopeIds = new HashSet<Guid>();
        await using (var nats = new NatsClient(new NatsOpts
        {
            Url = $"nats://127.0.0.1:{state.NatsPort}",
            AuthOpts = new NatsAuthOpts { Token = state.NatsToken },
            ConnectTimeout = TimeSpan.FromSeconds(5),
            RequestTimeout = TimeSpan.FromSeconds(5)
        }))
        {
            var js = nats.CreateJetStreamContext();
            var stream = await js.GetStreamAsync(streamName);
            var firstSeq = Math.Max(1UL, stream.Info.State.FirstSeq);
            var lastSeq = stream.Info.State.LastSeq;
            Assert.True(lastSeq >= firstSeq && (lastSeq - firstSeq + 1) >= (ulong)envelopeIds.Length);
            for (ulong seq = firstSeq; seq <= lastSeq; seq++)
            {
                var msg = await stream.GetAsync(new NATS.Client.JetStream.Models.StreamMsgGetRequest { Seq = seq });
                var raw = msg.Message.Data;
                Assert.True(DeliveryBrokerJob.TryParse(raw.Span, out var job));
                Assert.NotNull(job);
                seenEnvelopeIds.Add(job.EnvelopeId);
                brokerPayloads.Add(Encoding.UTF8.GetString(raw.Span));
            }
        }
        foreach (var expectedId in envelopeIds)
            Assert.Contains(expectedId, seenEnvelopeIds);

        // 2. Inspect all 7 messaging tables + 3 identity audit tables in PostgreSQL.
        await using var owner = await OwnerAsync();
        Assert.Equal((long)envelopeIds.Length, await SqlAsync(owner,
            "SELECT count(*) FROM amdn_messaging.envelopes WHERE envelope_id = ANY(@ids)", ("ids", envelopeIds)));

        var dbRows = new List<string>();
        foreach (var query in new[]
        {
            "SELECT row_to_json(t)::text FROM amdn_messaging.envelopes t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.delivery_events t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.outbox_events t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.message_commands t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.inbox_deliveries t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.processed_events t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(r)::text FROM amdn_messaging.delivery_receipts r JOIN amdn_messaging.inbox_deliveries d USING(tenant_id,delivery_id) WHERE d.envelope_id = ANY(@ids)"
        })
        {
            await using var cmd = new NpgsqlCommand(query, owner);
            cmd.Parameters.AddWithValue("ids", envelopeIds);
            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync()) dbRows.Add(reader.GetString(0));
        }

        foreach (var auditTable in new[]
        {
            "amdn_identity.provisioning_audit",
            "amdn_identity.device_ceremony_audit",
            "amdn_identity.device_administration_audit"
        })
        {
            await using var cmd = new NpgsqlCommand($"SELECT row_to_json(t)::text FROM {auditTable} t", owner);
            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync()) dbRows.Add(reader.GetString(0));
        }

        foreach (var canary in canaries)
        {
            var utf8 = Encoding.UTF8.GetBytes(canary);
            var encodings = new[]
            {
                canary,
                Convert.ToBase64String(utf8),
                MessageSubmissionParser.EncodeBase64Url(utf8),
                Convert.ToHexStringLower(utf8)
            };

            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.envelopes
                WHERE envelope_id = ANY(@ids) AND position(@raw IN ciphertext) > 0
                """, ("ids", envelopeIds), ("raw", utf8)));
            Assert.Equal(0L, await SqlAsync(owner, """
                SELECT count(*) FROM amdn_messaging.inbox_deliveries
                WHERE envelope_id = ANY(@ids) AND position(@raw IN ciphertext) > 0
                """, ("ids", envelopeIds), ("raw", utf8)));

            foreach (var needle in encodings)
            {
                Assert.DoesNotContain(dbRows, row => row.Contains(needle, StringComparison.OrdinalIgnoreCase));
                Assert.DoesNotContain(brokerPayloads, payload => payload.Contains(needle, StringComparison.OrdinalIgnoreCase));
                Assert.DoesNotContain(gatewayLogs, line => line.Contains(needle, StringComparison.OrdinalIgnoreCase));
                Assert.DoesNotContain(workerLogs, line => line.Contains(needle, StringComparison.OrdinalIgnoreCase));
            }
        }
    }

    private WebApplicationFactory<Program> CreateGateway(RunState state, LogCaptureProvider logCapture)
    {
        var settings = new Dictionary<string, string?>
        {
            ["MessagingApi:Enabled"] = "true",
            ["MessagingApi:ConnectionString"] = state.IdentityConnection("messaging"),
            ["MessagingApi:MaximumPoolSize"] = "2",
            ["MessagingApi:RequestsPerMinute"] = "600",
            ["MessagingApi:ActorRequestsPerMinute"] = "300",
            ["MessagingApi:TenantRequestsPerMinute"] = "300",
            ["MessagingApi:AllowedEncryptionProfiles:0"] = CandidateProfile
        };
        return oidc.Application<Program>(settings, https: true, configure: services =>
            services.AddLogging(logging =>
            {
                logging.SetMinimumLevel(LogLevel.Information);
                logging.AddProvider(logCapture);
            }));
    }

    private static IHost BuildWorkerHost(RunState state, string stream, string subject, string consumer, LogCaptureProvider logCapture)
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = "Testing" });
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Information);
        builder.Logging.AddProvider(logCapture);
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["DeliveryWorkers:Enabled"] = "true",
            ["DeliveryWorkers:DatabaseConnectionString"] = state.IdentityConnection("delivery"),
            ["DeliveryWorkers:MaximumPoolSize"] = "2",
            ["DeliveryWorkers:NatsUrl"] = $"nats://127.0.0.1:{state.NatsPort}",
            ["DeliveryWorkers:NatsAuthToken"] = state.NatsToken,
            ["DeliveryWorkers:StreamName"] = stream,
            ["DeliveryWorkers:SubjectName"] = subject,
            ["DeliveryWorkers:ConsumerName"] = consumer,
            ["DeliveryWorkers:BatchSize"] = "50",
            ["DeliveryWorkers:PollIntervalMs"] = "100",
            ["DeliveryWorkers:MaxDeliverAttempts"] = "5",
            ["DeliveryWorkers:AckWaitSeconds"] = "5"
        });
        DeliveryWorkerHost.Configure(builder);
        return builder.Build();
    }

    private static DeliveryWorkerRuntime CreateRuntime(RunState state, string stream, string subject, string consumer) =>
        new(Options.Create(new DeliveryWorkerSettings
        {
            Enabled = true,
            DatabaseConnectionString = state.IdentityConnection("delivery"),
            MaximumPoolSize = 2,
            NatsUrl = $"nats://127.0.0.1:{state.NatsPort}",
            NatsAuthToken = state.NatsToken,
            StreamName = stream,
            SubjectName = subject,
            ConsumerName = consumer,
            BatchSize = 50,
            PollIntervalMs = 100,
            MaxDeliverAttempts = 5,
            AckWaitSeconds = 5
        }));

    private string Token(string subject, string scope) =>
        oidc.Token(claims =>
        {
            claims["sub"] = subject;
            claims["scope"] = scope;
        });

    private async Task<JsonElement> GetDirectoryOkAsync(HttpClient client, string subject, Guid tenantId, string address)
    {
        using var resp = await SendHttpAsync(client, HttpMethod.Get,
            $"/v1/directory/{address}?tenant_id={tenantId:D}", Token(subject, "directory.resolve"));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.True(resp.Headers.CacheControl?.NoStore ?? false);
        return ParseJson(await resp.Content.ReadAsStringAsync());
    }

    private async Task<Guid> SubmitMessageOkAsync(
        HttpClient client, string subject, Guid tenantId, string idempotencyKey, byte[] body)
    {
        using var resp = await SendHttpAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={tenantId:D}", Token(subject, "message.send"), body, idempotencyKey);
        Assert.Equal(HttpStatusCode.Accepted, resp.StatusCode);
        Assert.True(resp.Headers.CacheControl?.NoStore ?? false);
        return ParseJson(await resp.Content.ReadAsStringAsync()).GetProperty("envelope_id").GetGuid();
    }

    private async Task WaitForStatusAsync(
        HttpClient client, string subject, Guid tenantId, Guid envelopeId,
        string expectedState, bool delivered, string expectedReason = "none")
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(20);
        JsonElement last = default;
        while (DateTimeOffset.UtcNow < deadline)
        {
            using var resp = await SendHttpAsync(client, HttpMethod.Get,
                $"/v1/messages/{envelopeId:D}/status?tenant_id={tenantId:D}", Token(subject, "message.status"));
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            last = ParseJson(await resp.Content.ReadAsStringAsync());
            if (last.GetProperty("state").GetString() == expectedState)
            {
                Assert.Equal(delivered, last.GetProperty("delivered").GetBoolean());
                Assert.Equal(expectedReason, last.GetProperty("reason").GetString());
                return;
            }
            await Task.Delay(250);
        }
        Assert.Equal(expectedState, last.ValueKind == JsonValueKind.Object ? last.GetProperty("state").GetString() : "<none>");
    }

    private async Task AssertStatusAsync(
        HttpClient client, string subject, Guid tenantId, Guid envelopeId,
        string expectedState, bool delivered, string expectedReason)
    {
        using var resp = await SendHttpAsync(client, HttpMethod.Get,
            $"/v1/messages/{envelopeId:D}/status?tenant_id={tenantId:D}", Token(subject, "message.status"));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.True(resp.Headers.CacheControl?.NoStore ?? false);
        var status = ParseJson(await resp.Content.ReadAsStringAsync());
        Assert.Equal(expectedState, status.GetProperty("state").GetString());
        Assert.Equal(delivered, status.GetProperty("delivered").GetBoolean());
        Assert.Equal(expectedReason, status.GetProperty("reason").GetString());
    }

    private async Task<(List<JsonElement> Items, int PageCount, List<string> Cursors)> DrainInboxAsync(
        HttpClient client, string subject, Guid tenantId, int limit, int maxPages = 20)
    {
        var results = new List<JsonElement>();
        var cursors = new List<string>();
        var token = Token(subject, "inbox.read");
        string? cursor = null;
        var pageCount = 0;
        do
        {
            Assert.True(pageCount < maxPages);
            pageCount++;
            var url = $"/v1/inbox?tenant_id={tenantId:D}&limit={limit}"
                + (cursor is null ? "" : $"&cursor={Uri.EscapeDataString(cursor)}");
            using var resp = await SendHttpAsync(client, HttpMethod.Get, url, token);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.True(resp.Headers.CacheControl?.NoStore ?? false);
            var page = ParseJson(await resp.Content.ReadAsStringAsync());
            var pageItems = page.GetProperty("items");
            Assert.True(pageItems.GetArrayLength() <= limit);
            foreach (var item in pageItems.EnumerateArray())
                results.Add(item.Clone());
            var nextCursor = page.GetProperty("next_cursor");
            if (nextCursor.ValueKind == JsonValueKind.String)
            {
                cursor = nextCursor.GetString();
                Assert.False(string.IsNullOrWhiteSpace(cursor));
                Assert.DoesNotContain(cursor, cursors);
                cursors.Add(cursor);
            }
            else
            {
                Assert.Equal(JsonValueKind.Null, nextCursor.ValueKind);
                cursor = null;
            }
        }
        while (cursor is not null);
        return (results, pageCount, cursors);
    }

    private static async Task<string> OpenInboxItemAsync(
        NodeMlsProbe probe, string clientName, string expectedSenderAddress, JsonElement senderEntry, JsonElement inboxItem)
    {
        var env = inboxItem.GetProperty("envelope");
        var sub = env.GetProperty("submission");
        var opened = await probe.CallAsync(new
        {
            op = "open",
            name = clientName,
            expectedSenderAddress,
            senderEntry,
            conversationId = sub.GetProperty("conversation_id").GetString()!,
            clientMessageId = sub.GetProperty("client_message_id").GetString()!,
            expiresAt = sub.GetProperty("expires_at").GetString()!,
            recipientKeyId = inboxItem.GetProperty("recipient_key_id").GetString()!,
            sealedBase64Url = sub.GetProperty("payload").GetProperty("ciphertext").GetString()!
        });
        return opened.GetProperty("plaintext").GetString()!;
    }

    private async Task<JsonElement> AckDeliveryOkAsync(
        HttpClient client, string subject, Guid tenantId, Guid deliveryId, Guid deviceId)
    {
        using var resp = await SendHttpAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{deliveryId:D}/ack?tenant_id={tenantId:D}",
            Token(subject, "delivery.ack"),
            JsonSerializer.SerializeToUtf8Bytes(new { device_id = deviceId.ToString("D"), receipt_kind = "device_stored" }));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.True(resp.Headers.CacheControl?.NoStore ?? false);
        var receipt = ParseJson(await resp.Content.ReadAsStringAsync());
        Assert.Equal(deliveryId, receipt.GetProperty("delivery_id").GetGuid());
        Assert.Equal(deviceId, receipt.GetProperty("device_id").GetGuid());
        Assert.Equal("device_stored", receipt.GetProperty("receipt_kind").GetString());
        return receipt;
    }

    private static async Task<HttpResponseMessage> SendHttpAsync(
        HttpClient client, HttpMethod method, string path, string token, byte[]? body = null, string? idempotencyKey = null)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (idempotencyKey is not null) request.Headers.Add("Idempotency-Key", idempotencyKey);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse("application/json");
        }
        return await client.SendAsync(request);
    }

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

    private async Task<(PersonalPostman Postman, string Subject, Guid DeviceId)> SeedOwnerWithActiveDeviceAsync(string label)
    {
        await using var provisioning = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(provisioning);
        var subject = $"{label}-{Guid.NewGuid():N}";
        var postman = await provisioner.EnsureMemberAsync(await provisioner.CreateTenantAsync(), oidc.Issuer, subject);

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
        return (postman, subject, deviceId);
    }

    private async Task<(Guid KeyId, string FingerprintHex)> SeedMessagingKeyAndAddressAsync(
        PersonalPostman postman, Guid deviceId, byte[] publicKeyBytes, string address)
    {
        await using var owner = await OwnerAsync();
        await using var cmd = new NpgsqlCommand("""
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@t,@u,@d,@p,@bytes) RETURNING key_id, encode(key_fingerprint,'hex')
            """, owner);
        cmd.Parameters.AddWithValue("t", postman.TenantId);
        cmd.Parameters.AddWithValue("u", postman.UserId);
        cmd.Parameters.AddWithValue("d", deviceId);
        cmd.Parameters.AddWithValue("p", CandidateProfile);
        cmd.Parameters.AddWithValue("bytes", publicKeyBytes);
        await using var reader = await cmd.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        var keyId = reader.GetGuid(0);
        var fp = reader.GetString(1);
        await reader.CloseAsync();

        await SqlAsync(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@t,@u,@p,@a)
            """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", address));
        return (keyId, fp);
    }

    private async Task GrantAllMessagingActionsAsync(PersonalPostman postman)
    {
        await using var owner = await OwnerAsync();
        foreach (var action in new[] { "message.send", "message.status", "directory.resolve", "inbox.read", "delivery.ack" })
        {
            await SqlAsync(owner, """
                INSERT INTO amdn_messaging.messaging_grants(tenant_id,user_id,postman_id,action,status,expires_at)
                VALUES(@t,@u,@p,@a,'active',clock_timestamp()+interval '1 hour')
                """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", action));
        }
    }

    private static string FormatMicrosUtc(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);

    private static JsonElement ParseJson(string content) => JsonDocument.Parse(content).RootElement.Clone();

    private static byte[] DecodeBase64Url(string text)
    {
        var padded = text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - text.Length % 4) % 4);
        return Convert.FromBase64String(padded);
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

    private sealed class LogCaptureProvider : ILoggerProvider, ISupportExternalScope
    {
        private readonly ConcurrentQueue<string> _messages = new();
        private volatile IExternalScopeProvider _scopes = new LoggerExternalScopeProvider();

        public ILogger CreateLogger(string categoryName) => new CaptureLogger(_messages, () => _scopes);
        public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;
        public string[] Snapshot() => _messages.ToArray();
        public void Dispose() { }

        private sealed class CaptureLogger(ConcurrentQueue<string> messages, Func<IExternalScopeProvider> getScopes) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => getScopes().Push(state);
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                var builder = new StringBuilder(formatter(state, exception));
                getScopes().ForEachScope((scope, sb) =>
                {
                    if (scope is IEnumerable<KeyValuePair<string, object?>> pairs)
                    {
                        foreach (var pair in pairs)
                            sb.Append(" | ").Append(pair.Key).Append('=').Append(pair.Value);
                    }
                    else if (scope is System.Collections.IDictionary dict)
                    {
                        foreach (System.Collections.DictionaryEntry entry in dict)
                            sb.Append(" | ").Append(entry.Key).Append('=').Append(entry.Value);
                    }
                    else if (scope is not null)
                    {
                        sb.Append(" | scope=").Append(scope);
                    }
                }, builder);
                if (exception is not null)
                    builder.Append(" | exception=").Append(exception);
                messages.Enqueue(builder.ToString());
            }
        }
    }

    private sealed class NodeMlsProbe : IAsyncDisposable
    {
        private readonly Process _process;

        private NodeMlsProbe(Process process) => _process = process;

        public static NodeMlsProbe Start()
        {
            var script = FindRepoFile("clients/crypto/f2-acceptance-probe.mjs");
            var start = new ProcessStartInfo("node")
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            start.ArgumentList.Add(script);
            var process = Process.Start(start) ?? throw new InvalidOperationException("Failed to start Node MLS probe.");
            _ = process.StandardError.ReadToEndAsync();
            return new NodeMlsProbe(process);
        }

        public async Task<JsonElement> CallAsync(object payload)
        {
            await _process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(payload));
            await _process.StandardInput.FlushAsync();
            var line = await _process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20))
                ?? throw new InvalidOperationException("Node MLS probe exited unexpectedly.");
            using var doc = JsonDocument.Parse(line);
            var response = doc.RootElement.Clone();
            Assert.True(response.GetProperty("ok").GetBoolean(),
                "MLS probe call failed: " + (response.TryGetProperty("error_name", out var err) ? err.GetString() : "unknown"));
            return response;
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                _process.StandardInput.Close();
                if (!_process.HasExited)
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await _process.WaitForExitAsync(cts.Token);
                }
            }
            catch
            {
                if (!_process.HasExited) _process.Kill(entireProcessTree: true);
            }
            finally
            {
                _process.Dispose();
            }
        }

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
}
