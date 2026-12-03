using System.Formats.Cbor;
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
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F3.4 opt-in Gateway HTTPS GET /v1/inbox and POST /v1/deliveries/{id}/ack tests
// against real disposable PostgreSQL 18 and synthetic OIDC tokens.
public sealed class InboxAndAckHttpTests(OidcFixture oidc) : IClassFixture<OidcFixture>
{
    private const string Rp = "inbox-http.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private readonly RunState _state = RunState.Load();

    private sealed record SeededMember(
        PersonalPostman Postman,
        string Subject,
        Guid DeviceId,
        Guid KeyId,
        string Address);

    [Fact]
    public async Task DefaultDisabledInboxAndAckRoutesReturn404()
    {
        await using var host = CreateGateway(enabled: false);
        using var client = HttpsClient(host);
        var tenantId = Guid.NewGuid();
        var token = Token("disabled-inbox-user", "inbox.read delivery.ack");

        using var inboxResp = await SendAsync(client, HttpMethod.Get, $"/v1/inbox?tenant_id={tenantId:D}", token);
        Assert.Equal(HttpStatusCode.NotFound, inboxResp.StatusCode);

        using var ackResp = await SendAsync(client, HttpMethod.Post, $"/v1/deliveries/{Guid.NewGuid():D}/ack?tenant_id={tenantId:D}",
            token, body: BuildAckBody(Guid.NewGuid()));
        Assert.Equal(HttpStatusCode.NotFound, ackResp.StatusCode);
    }

    [Fact]
    public async Task TwoTenantInboxPaginationAckAndSenderStatusOverHttps()
    {
        var alice = await SeedMemberAsync("alice-inb");
        var bob = await SeedMemberAsync("bob-inb");
        await GrantActionsAsync(alice.Postman, "message.send", "message.status");
        await GrantActionsAsync(bob.Postman, "inbox.read", "delivery.ack");

        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile]);
        using var client = HttpsClient(host);

        var aesKey = RandomNumberGenerator.GetBytes(32);
        var expectedCanaries = new Dictionary<Guid, string>();
        var submittedEnvelopes = new List<Guid>();

        for (var i = 0; i < 3; i++)
        {
            var canary = $"INBOX-CANARY-{i}-{Guid.NewGuid():N}";
            var sealedPayload = SealAead(aesKey, canary);
            var envId = await SubmitOverHttpsAsync(client, alice, bob, sealedPayload, TimeSpan.FromMinutes(10));
            await DeliverEnvelopeAsync(alice, bob, envId);
            expectedCanaries[envId] = canary;
            submittedEnvelopes.Add(envId);
        }

        // Page 1: limit=2 returns first 2 items + opaque next_cursor.
        var bobInboxToken = Token(bob.Subject, "inbox.read");
        var seenDeliveries = new List<Guid>();
        var seenEnvelopes = new List<Guid>();
        string? cursor;

        using (var page1 = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=2", bobInboxToken))
        {
            Assert.Equal(HttpStatusCode.OK, page1.StatusCode);
            AssertNoStore(page1);
            var doc = ParseJson(await page1.Content.ReadAsStringAsync());
            var items = doc.GetProperty("items");
            Assert.Equal(2, items.GetArrayLength());
            cursor = doc.GetProperty("next_cursor").GetString();
            Assert.False(string.IsNullOrEmpty(cursor));
            Assert.InRange(cursor!.Length, 1, InboxCursorCodec.MaximumTokenLength);

            foreach (var item in items.EnumerateArray())
            {
                VerifyInboxItemAndCanary(item, alice, bob, aesKey, expectedCanaries, "INBOX_STORED", 1);
                seenDeliveries.Add(item.GetProperty("delivery_id").GetGuid());
                seenEnvelopes.Add(item.GetProperty("envelope").GetProperty("envelope_id").GetGuid());
            }
        }

        // Page 2: using cursor returns final 1 item + next_cursor: null.
        using (var page2 = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=2&cursor={Uri.EscapeDataString(cursor!)}", bobInboxToken))
        {
            Assert.Equal(HttpStatusCode.OK, page2.StatusCode);
            AssertNoStore(page2);
            var doc = ParseJson(await page2.Content.ReadAsStringAsync());
            var items = doc.GetProperty("items");
            Assert.Equal(1, items.GetArrayLength());
            Assert.Equal(JsonValueKind.Null, doc.GetProperty("next_cursor").ValueKind);

            var item = items[0];
            VerifyInboxItemAndCanary(item, alice, bob, aesKey, expectedCanaries, "INBOX_STORED", 1);
            seenDeliveries.Add(item.GetProperty("delivery_id").GetGuid());
            seenEnvelopes.Add(item.GetProperty("envelope").GetProperty("envelope_id").GetGuid());
        }

        Assert.Equal(submittedEnvelopes, seenEnvelopes);

        // Bob acknowledges delivery 0 over HTTPS -> 200 Receipt, and duplicate ack returns exact same receipt.
        var bobAckToken = Token(bob.Subject, "delivery.ack");
        var firstDeliveryId = seenDeliveries[0];
        var firstEnvelopeId = seenEnvelopes[0];
        Guid receiptId;
        string receivedAt;

        using (var ackResp = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{firstDeliveryId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            bobAckToken, body: BuildAckBody(bob.DeviceId)))
        {
            Assert.Equal(HttpStatusCode.OK, ackResp.StatusCode);
            AssertNoStore(ackResp);
            var receipt = ParseJson(await ackResp.Content.ReadAsStringAsync());
            receiptId = receipt.GetProperty("receipt_id").GetGuid();
            receivedAt = receipt.GetProperty("received_at").GetString()!;
            Assert.NotEqual(Guid.Empty, receiptId);
            Assert.Equal(firstDeliveryId, receipt.GetProperty("delivery_id").GetGuid());
            Assert.Equal(bob.DeviceId, receipt.GetProperty("device_id").GetGuid());
            Assert.Equal("device_stored", receipt.GetProperty("receipt_kind").GetString());
            Assert.EndsWith("Z", receivedAt, StringComparison.Ordinal);
        }

        using (var dupResp = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{firstDeliveryId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            bobAckToken, body: BuildAckBody(bob.DeviceId)))
        {
            Assert.Equal(HttpStatusCode.OK, dupResp.StatusCode);
            AssertNoStore(dupResp);
            var dupReceipt = ParseJson(await dupResp.Content.ReadAsStringAsync());
            Assert.Equal(receiptId, dupReceipt.GetProperty("receipt_id").GetGuid());
            Assert.Equal(receivedAt, dupReceipt.GetProperty("received_at").GetString());
        }

        // Sender Alice sees DEVICE_ACKED (delivered: true) on GET /v1/messages/{id}/status.
        using (var statusResp = await SendAsync(client, HttpMethod.Get,
            $"/v1/messages/{firstEnvelopeId:D}/status?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "message.status")))
        {
            Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
            AssertNoStore(statusResp);
            var status = ParseJson(await statusResp.Content.ReadAsStringAsync());
            Assert.Equal("DEVICE_ACKED", status.GetProperty("state").GetString());
            Assert.True(status.GetProperty("delivered").GetBoolean());
            Assert.Equal("none", status.GetProperty("reason").GetString());
        }

        // Bob's inbox now shows item 0 as DEVICE_ACKED (state_version=2) alongside unacked items.
        using (var refreshed = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", bobInboxToken))
        {
            Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
            var items = ParseJson(await refreshed.Content.ReadAsStringAsync()).GetProperty("items");
            Assert.Equal(3, items.GetArrayLength());
            Assert.Equal("DEVICE_ACKED", items[0].GetProperty("state").GetString());
            Assert.Equal(2L, items[0].GetProperty("state_version").GetInt64());
            Assert.Equal("INBOX_STORED", items[1].GetProperty("state").GetString());
        }
    }

    [Fact]
    public async Task CursorBindingExpiry410AndExpiredItemExclusionOverHttps()
    {
        var alice = await SeedMemberAsync("alice-cur");
        var bob = await SeedMemberAsync("bob-cur");
        var carol = await SeedMemberAsync("carol-cur", bob.Postman.TenantId);
        await GrantActionsAsync(alice.Postman, "message.send", "message.status", "inbox.read");
        await GrantActionsAsync(bob.Postman, "inbox.read", "delivery.ack");
        await GrantActionsAsync(carol.Postman, "inbox.read");

        var cursorKey = MessageSubmissionParser.EncodeBase64Url(RandomNumberGenerator.GetBytes(32));
        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile],
            cursorKey: cursorKey, cursorRetentionSeconds: 2);
        using var client = HttpsClient(host);

        var envLong1 = await SubmitOverHttpsAsync(client, alice, bob, RandomNumberGenerator.GetBytes(40), TimeSpan.FromMinutes(10));
        await DeliverEnvelopeAsync(alice, bob, envLong1);
        var envShort = await SubmitOverHttpsAsync(client, alice, bob, RandomNumberGenerator.GetBytes(40), TimeSpan.FromSeconds(2));
        var delShort = await DeliverEnvelopeAsync(alice, bob, envShort);
        var envLong2 = await SubmitOverHttpsAsync(client, alice, bob, RandomNumberGenerator.GetBytes(40), TimeSpan.FromMinutes(10));
        await DeliverEnvelopeAsync(alice, bob, envLong2);

        var bobToken = Token(bob.Subject, "inbox.read");
        string cursor1;
        using (var page1 = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=1", bobToken))
        {
            Assert.Equal(HttpStatusCode.OK, page1.StatusCode);
            cursor1 = ParseJson(await page1.Content.ReadAsStringAsync()).GetProperty("next_cursor").GetString()!;
        }

        // Tampered cursor, cross-user cursor (Carol in same tenant) and cross-tenant cursor (Alice) all fail 400.
        var tampered = (cursor1[5] == 'a' ? 'b' : 'a') + cursor1[1..];
        using (var badTamper = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&cursor={Uri.EscapeDataString(tampered)}", bobToken))
            AssertProblem(badTamper, HttpStatusCode.BadRequest);

        using (var crossUser = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&cursor={Uri.EscapeDataString(cursor1)}",
            Token(carol.Subject, "inbox.read")))
            AssertProblem(crossUser, HttpStatusCode.BadRequest);

        using (var crossTenant = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={alice.Postman.TenantId:D}&cursor={Uri.EscapeDataString(cursor1)}",
            Token(alice.Subject, "inbox.read")))
            AssertProblem(crossTenant, HttpStatusCode.BadRequest);

        // Wait past both cursor retention (2s) and envShort TTL (2s).
        await Task.Delay(TimeSpan.FromSeconds(3));

        // Expired cursor returns 410 cursor_expired conforming to OpenAPI Error410.
        using (var expiredCursorResp = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&cursor={Uri.EscapeDataString(cursor1)}", bobToken))
        {
            AssertProblem(expiredCursorResp, HttpStatusCode.Gone);
            AssertNoStore(expiredCursorResp);
        }

        // Fresh snapshot excludes expired non-acked envShort even before ExpirySweepWorker runs.
        string cursor2;
        using (var freshResp = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=1", bobToken))
        {
            Assert.Equal(HttpStatusCode.OK, freshResp.StatusCode);
            var doc = ParseJson(await freshResp.Content.ReadAsStringAsync());
            cursor2 = doc.GetProperty("next_cursor").GetString()!;
        }

        using (var allFresh = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", bobToken))
        {
            Assert.Equal(HttpStatusCode.OK, allFresh.StatusCode);
            var ids = ParseJson(await allFresh.Content.ReadAsStringAsync())
                .GetProperty("items").EnumerateArray()
                .Select(i => i.GetProperty("envelope").GetProperty("envelope_id").GetGuid()).ToArray();
            Assert.Equal([envLong1, envLong2], ids);
        }

        // Ack on expired delivery returns 409 conflict and transitions it to EXPIRED.
        using (var ackExpired = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{delShort:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(bob.Subject, "delivery.ack"), body: BuildAckBody(bob.DeviceId)))
            AssertProblem(ackExpired, HttpStatusCode.Conflict);

        // Device replacement invalidates cursor bound to old device (400) and yields empty inbox for new device.
        await ReplaceActiveDeviceAsync(bob);
        using (var staleDeviceCursor = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&cursor={Uri.EscapeDataString(cursor2)}", bobToken))
            AssertProblem(staleDeviceCursor, HttpStatusCode.BadRequest);

        using (var newDeviceInbox = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", bobToken))
        {
            Assert.Equal(HttpStatusCode.OK, newDeviceInbox.StatusCode);
            var doc = ParseJson(await newDeviceInbox.Content.ReadAsStringAsync());
            Assert.Empty(doc.GetProperty("items").EnumerateArray());
            Assert.Equal(JsonValueKind.Null, doc.GetProperty("next_cursor").ValueKind);
        }
    }

    [Fact]
    public async Task ConcurrentCommitCommittedVisibilityPaginationNeverSkipsRows()
    {
        var alice = await SeedMemberAsync("alice-vis");
        var bob = await SeedMemberAsync("bob-vis");
        await GrantActionsAsync(alice.Postman, "message.send");
        await GrantActionsAsync(bob.Postman, "inbox.read");

        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile]);
        using var client = HttpsClient(host);

        var env1 = await SubmitOverHttpsAsync(client, alice, bob, RandomNumberGenerator.GetBytes(32), TimeSpan.FromMinutes(10));
        var env2 = await SubmitOverHttpsAsync(client, alice, bob, RandomNumberGenerator.GetBytes(32), TimeSpan.FromMinutes(10));
        var env3 = await SubmitOverHttpsAsync(client, alice, bob, RandomNumberGenerator.GetBytes(32), TimeSpan.FromMinutes(10));

        // Start delivery of env1 BEFORE env2/env3, but delay env1's commit behind an envelope lock so env2 & env3
        // commit first and page 1 is read before env1 commits. Committed-visibility ordering MUST still deliver env1
        // on a subsequent page without skipping it.
        var bobToken = Token(bob.Subject, "inbox.read");
        var collected = new List<Guid>();
        string page1Cursor;

        await using var delPool = DeliveryDatabase.Pool(_state.IdentityConnection("delivery"), 2);
        var delivery = new DeliveryStore(delPool);
        var ev1 = await GetOutboxEventIdAsync(env1);

        Task<InboxDeliveryResult> delayedDelivery1;
        await using (var blocker = await OwnerAsync())
        await using (var tx = await blocker.BeginTransactionAsync())
        {
            await using (var lockCmd = new NpgsqlCommand("SELECT 1 FROM amdn_messaging.envelopes WHERE envelope_id=@e FOR UPDATE", blocker, tx))
            {
                lockCmd.Parameters.AddWithValue("e", env1);
                Assert.Equal(1, await lockCmd.ExecuteScalarAsync());
            }

            delayedDelivery1 = delivery.DeliverToInboxAsync(
                ev1, alice.Postman.TenantId, env1, bob.Postman.TenantId, bob.Postman.UserId, bob.DeviceId, bob.KeyId);

            // Commit env2 and env3 while env1 is in-flight.
            await DeliverEnvelopeAsync(alice, bob, env2);
            await DeliverEnvelopeAsync(alice, bob, env3);

            // Read Page 1 (limit=1) while env1 is still uncommitted.
            using var page1 = await SendAsync(client, HttpMethod.Get,
                $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=1", bobToken);
            Assert.Equal(HttpStatusCode.OK, page1.StatusCode);
            var doc = ParseJson(await page1.Content.ReadAsStringAsync());
            var item = Assert.Single(doc.GetProperty("items").EnumerateArray());
            collected.Add(item.GetProperty("envelope").GetProperty("envelope_id").GetGuid());
            page1Cursor = doc.GetProperty("next_cursor").GetString()!;

            await tx.CommitAsync();
        }

        var del1Result = await delayedDelivery1;
        Assert.Equal("inbox_stored", del1Result.Outcome);

        // Continue paginating from page1Cursor until next_cursor is null.
        string? cursor = page1Cursor;
        while (cursor is not null)
        {
            using var page = await SendAsync(client, HttpMethod.Get,
                $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=1&cursor={Uri.EscapeDataString(cursor)}", bobToken);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            var doc = ParseJson(await page.Content.ReadAsStringAsync());
            foreach (var item in doc.GetProperty("items").EnumerateArray())
                collected.Add(item.GetProperty("envelope").GetProperty("envelope_id").GetGuid());
            cursor = doc.GetProperty("next_cursor").ValueKind == JsonValueKind.String
                ? doc.GetProperty("next_cursor").GetString()
                : null;
        }

        Assert.Equal(3, collected.Count);
        Assert.Equal(3, collected.Distinct().Count());
        Assert.Contains(env1, collected);
        Assert.Contains(env2, collected);
        Assert.Contains(env3, collected);
    }

    [Fact]
    public async Task TransportSecurityScopesValidationBudgetsAndRoleIsolationOverHttps()
    {
        var alice = await SeedMemberAsync("alice-sec");
        var bob = await SeedMemberAsync("bob-sec");
        var carol = await SeedMemberAsync("carol-sec", bob.Postman.TenantId);
        await GrantActionsAsync(alice.Postman, "message.send");

        // 1. Plain HTTP rejected with 400 + no-store.
        await using (var httpHost = CreateGateway(enabled: true, profiles: [CandidateProfile], https: false))
        using (var httpClient = oidc.Client(httpHost))
        {
            using var plainInbox = await SendAsync(httpClient, HttpMethod.Get,
                $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "inbox.read"));
            AssertProblem(plainInbox, HttpStatusCode.BadRequest);
            AssertNoStore(plainInbox);

            using var plainAck = await SendAsync(httpClient, HttpMethod.Post,
                $"/v1/deliveries/{Guid.NewGuid():D}/ack?tenant_id={bob.Postman.TenantId:D}",
                Token(bob.Subject, "delivery.ack"), body: BuildAckBody(bob.DeviceId));
            AssertProblem(plainAck, HttpStatusCode.BadRequest);
            AssertNoStore(plainAck);
        }

        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile], rpm: 100, actorRpm: 50, tenantRpm: 50);
        using var client = HttpsClient(host);

        var envId = await SubmitOverHttpsAsync(client, alice, bob, RandomNumberGenerator.GetBytes(32), TimeSpan.FromMinutes(10));
        var delId = await DeliverEnvelopeAsync(alice, bob, envId);

        // 2. Unauthenticated -> 401; wrong scope -> 403; missing DB grant -> 403.
        using (var noAuth = await client.GetAsync($"/v1/inbox?tenant_id={bob.Postman.TenantId:D}"))
            AssertProblem(noAuth, HttpStatusCode.Unauthorized);

        using (var wrongScope = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "message.send")))
            AssertProblem(wrongScope, HttpStatusCode.Forbidden);

        using (var noGrantInbox = await SendAsync(client, HttpMethod.Get,
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "inbox.read")))
            AssertProblem(noGrantInbox, HttpStatusCode.Forbidden);

        using (var noGrantAck = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{delId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(bob.Subject, "delivery.ack"), body: BuildAckBody(bob.DeviceId)))
            AssertProblem(noGrantAck, HttpStatusCode.Forbidden);

        await GrantActionsAsync(bob.Postman, "inbox.read", "delivery.ack");
        await GrantActionsAsync(carol.Postman, "inbox.read", "delivery.ack");

        // 3. Query, path, media-type, body-size and schema rejections.
        foreach (var badQuery in new[]
        {
            "/v1/inbox",
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=0",
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=101",
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&limit=05",
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&unknown=1",
            $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}&cursor="
        })
        {
            using var resp = await SendAsync(client, HttpMethod.Get, badQuery, Token(bob.Subject, "inbox.read"));
            AssertProblem(resp, HttpStatusCode.BadRequest);
        }

        using (var badId = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/not-a-uuid/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(bob.Subject, "delivery.ack"), body: BuildAckBody(bob.DeviceId)))
            AssertProblem(badId, HttpStatusCode.BadRequest);

        using (var badMedia = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{delId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(bob.Subject, "delivery.ack"), body: BuildAckBody(bob.DeviceId), contentType: "text/plain"))
            AssertProblem(badMedia, HttpStatusCode.UnsupportedMediaType);

        using (var tooLarge = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{delId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(bob.Subject, "delivery.ack"), body: new byte[DeviceAckParser.MaximumBodyBytes + 1]))
            AssertProblem(tooLarge, HttpStatusCode.RequestEntityTooLarge);

        using (var badBody = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{delId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(bob.Subject, "delivery.ack"), body: Encoding.UTF8.GetBytes($"{{\"device_id\":\"{bob.DeviceId:D}\",\"receipt_kind\":\"read\"}}")))
            AssertProblem(badBody, HttpStatusCode.BadRequest);

        using (var wrongDevice = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{delId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(bob.Subject, "delivery.ack"), body: BuildAckBody(Guid.NewGuid())))
            AssertProblem(wrongDevice, HttpStatusCode.Forbidden);

        using (var otherUser = await SendAsync(client, HttpMethod.Post,
            $"/v1/deliveries/{delId:D}/ack?tenant_id={bob.Postman.TenantId:D}",
            Token(carol.Subject, "delivery.ack"), body: BuildAckBody(bob.DeviceId)))
            AssertProblem(otherUser, HttpStatusCode.NotFound);

        // 4. Tenant rate-limit budget: ungranted outsider cannot burn Bob's tenant budget before preflight.
        await using (var tightHost = CreateGateway(enabled: true, profiles: [CandidateProfile], rpm: 10, actorRpm: 10, tenantRpm: 1))
        using (var tightClient = HttpsClient(tightHost))
        {
            using (var outsider = await SendAsync(tightClient, HttpMethod.Get,
                $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", Token(alice.Subject, "inbox.read")))
                AssertProblem(outsider, HttpStatusCode.NotFound);

            using (var firstOk = await SendAsync(tightClient, HttpMethod.Get,
                $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "inbox.read")))
                Assert.Equal(HttpStatusCode.OK, firstOk.StatusCode);

            using (var throttled = await SendAsync(tightClient, HttpMethod.Get,
                $"/v1/inbox?tenant_id={bob.Postman.TenantId:D}", Token(carol.Subject, "inbox.read")))
                AssertProblem(throttled, HttpStatusCode.TooManyRequests);
        }

        // 5. Sequence & visibility immutability/privilege checks.
        await using (var app = new NpgsqlConnection(_state.IdentityConnection("messaging")))
        {
            await app.OpenAsync();
            var seqErr = await Assert.ThrowsAsync<PostgresException>(() =>
                SqlAsync(app, "SELECT nextval('amdn_messaging.inbox_visibility_seq')"));
            Assert.Equal("42501", seqErr.SqlState);
        }

        await using (var owner = await OwnerAsync())
        {
            var immErr = await Assert.ThrowsAsync<PostgresException>(() =>
                SqlAsync(owner, "UPDATE amdn_messaging.inbox_deliveries SET visibility_seq=visibility_seq+1 WHERE delivery_id=@d", ("d", delId)));
            Assert.Equal("23514", immErr.SqlState);
        }
    }

    private WebApplicationFactory<Program> CreateGateway(
        bool enabled,
        string[]? profiles = null,
        int rpm = 100,
        int actorRpm = 50,
        int tenantRpm = 50,
        string? cursorKey = null,
        int cursorRetentionSeconds = 0,
        bool https = true)
    {
        var settings = new Dictionary<string, string?>();
        if (enabled)
        {
            settings["MessagingApi:Enabled"] = "true";
            settings["MessagingApi:ConnectionString"] = _state.IdentityConnection("messaging");
            settings["MessagingApi:MaximumPoolSize"] = "2";
            settings["MessagingApi:RequestsPerMinute"] = rpm.ToString();
            settings["MessagingApi:ActorRequestsPerMinute"] = actorRpm.ToString();
            settings["MessagingApi:TenantRequestsPerMinute"] = tenantRpm.ToString();
            if (profiles is not null)
                for (var i = 0; i < profiles.Length; i++)
                    settings[$"MessagingApi:AllowedEncryptionProfiles:{i}"] = profiles[i];
            if (!string.IsNullOrEmpty(cursorKey))
                settings["MessagingApi:InboxCursorKey"] = cursorKey;
            if (cursorRetentionSeconds != 0)
                settings["MessagingApi:InboxCursorRetentionSeconds"] = cursorRetentionSeconds.ToString();
        }
        return oidc.Application<Program>(settings, https);
    }

    private HttpClient HttpsClient(WebApplicationFactory<Program> host) => oidc.Client(host);

    private string Token(string subject, string scope) =>
        oidc.Token(claims =>
        {
            claims["sub"] = subject;
            claims["scope"] = scope;
        });

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        HttpMethod method,
        string path,
        string token,
        byte[]? body = null,
        string? idempotencyKey = null,
        string contentType = "application/json")
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (idempotencyKey is not null) request.Headers.Add("Idempotency-Key", idempotencyKey);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
        }
        return await client.SendAsync(request);
    }

    private async Task<Guid> SubmitOverHttpsAsync(
        HttpClient client,
        SeededMember sender,
        SeededMember recipient,
        byte[] ciphertext,
        TimeSpan ttl)
    {
        var now = DateTimeOffset.UtcNow;
        var body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = "amdn-envelope/1",
            client_message_id = Guid.NewGuid().ToString("D"),
            conversation_id = Guid.NewGuid().ToString("D"),
            recipient = new
            {
                address = recipient.Address,
                expected_device_id = recipient.DeviceId.ToString("D"),
                expected_key_id = recipient.KeyId.ToString("D")
            },
            created_at = now.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"),
            expires_at = now.Add(ttl).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"),
            payload = new
            {
                content_type = "application/octet-stream",
                encryption_profile = CandidateProfile,
                ciphertext = MessageSubmissionParser.EncodeBase64Url(ciphertext)
            }
        });
        using var resp = await SendAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={sender.Postman.TenantId:D}",
            Token(sender.Subject, "message.send"),
            body: body,
            idempotencyKey: "inb-http-" + Guid.NewGuid().ToString("N"));
        Assert.Equal(HttpStatusCode.Accepted, resp.StatusCode);
        return ParseJson(await resp.Content.ReadAsStringAsync()).GetProperty("envelope_id").GetGuid();
    }

    private async Task<Guid> DeliverEnvelopeAsync(SeededMember sender, SeededMember recipient, Guid envelopeId)
    {
        var eventId = await GetOutboxEventIdAsync(envelopeId);
        await using var delPool = DeliveryDatabase.Pool(_state.IdentityConnection("delivery"), 1);
        var store = new DeliveryStore(delPool);
        var res = await store.DeliverToInboxAsync(
            eventId, sender.Postman.TenantId, envelopeId,
            recipient.Postman.TenantId, recipient.Postman.UserId, recipient.DeviceId, recipient.KeyId);
        Assert.Equal("inbox_stored", res.Outcome);
        return res.DeliveryId!.Value;
    }

    private async Task<Guid> GetOutboxEventIdAsync(Guid envelopeId)
    {
        await using var owner = await OwnerAsync();
        return (Guid)(await SqlAsync(owner, "SELECT event_id FROM amdn_messaging.outbox_events WHERE envelope_id=@e", ("e", envelopeId)))!;
    }

    private static byte[] BuildAckBody(Guid deviceId) =>
        JsonSerializer.SerializeToUtf8Bytes(new { device_id = deviceId.ToString("D"), receipt_kind = "device_stored" });

    private static byte[] SealAead(byte[] key, string plaintext)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var cipher = new byte[plainBytes.Length];
        var tag = new byte[16];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plainBytes, cipher, tag);
        return [.. nonce, .. tag, .. cipher];
    }

    private static string OpenAead(byte[] key, byte[] sealedPayload)
    {
        var nonce = sealedPayload.AsSpan(0, 12);
        var tag = sealedPayload.AsSpan(12, 16);
        var cipher = sealedPayload.AsSpan(28);
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(nonce, cipher, tag, plain);
        return Encoding.UTF8.GetString(plain);
    }

    private static void VerifyInboxItemAndCanary(
        JsonElement item,
        SeededMember sender,
        SeededMember recipient,
        byte[] aesKey,
        Dictionary<Guid, string> expectedCanaries,
        string expectedState,
        long expectedVersion)
    {
        Assert.Equal(recipient.DeviceId, item.GetProperty("recipient_device_id").GetGuid());
        Assert.Equal(recipient.KeyId, item.GetProperty("recipient_key_id").GetGuid());
        Assert.Equal(expectedState, item.GetProperty("state").GetString());
        Assert.Equal(expectedVersion, item.GetProperty("state_version").GetInt64());

        var env = item.GetProperty("envelope");
        var envId = env.GetProperty("envelope_id").GetGuid();
        var s = env.GetProperty("sender");
        Assert.Equal(sender.Postman.TenantId, s.GetProperty("tenant_id").GetGuid());
        Assert.Equal(sender.Postman.UserId, s.GetProperty("user_id").GetGuid());
        Assert.Equal(sender.Postman.PostmanId, s.GetProperty("postman_id").GetGuid());
        Assert.Equal(sender.DeviceId, s.GetProperty("device_id").GetGuid());
        Assert.Equal(sender.KeyId, s.GetProperty("key_id").GetGuid());

        var sub = env.GetProperty("submission");
        Assert.Equal("amdn-envelope/1", sub.GetProperty("version").GetString());
        Assert.Equal(recipient.Address, sub.GetProperty("recipient").GetProperty("address").GetString());
        Assert.Equal(recipient.DeviceId, sub.GetProperty("recipient").GetProperty("expected_device_id").GetGuid());
        Assert.Equal(recipient.KeyId, sub.GetProperty("recipient").GetProperty("expected_key_id").GetGuid());

        var payload = sub.GetProperty("payload");
        Assert.Equal("application/octet-stream", payload.GetProperty("content_type").GetString());
        Assert.Equal(CandidateProfile, payload.GetProperty("encryption_profile").GetString());
        var b64Url = payload.GetProperty("ciphertext").GetString()!;
        var padded = b64Url.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        var decrypted = OpenAead(aesKey, Convert.FromBase64String(padded));
        Assert.Equal(expectedCanaries[envId], decrypted);
    }

    private async Task ReplaceActiveDeviceAsync(SeededMember member)
    {
        await using var owner = await OwnerAsync();
        await SqlAsync(owner, "UPDATE amdn_identity.devices SET status='revoked' WHERE tenant_id=@t AND device_id=@d",
            ("t", member.Postman.TenantId), ("d", member.DeviceId));
        var newDeviceId = (Guid)(await SqlAsync(owner, """
            INSERT INTO amdn_identity.devices(tenant_id,user_id,rp_id,configuration_version,credential_id,public_key_cose,backup_eligible,backup_state,sign_count)
            VALUES(@t,@u,@rp,1,@cred,@pub,false,false,0) RETURNING device_id
            """, ("t", member.Postman.TenantId), ("u", member.Postman.UserId), ("rp", Rp),
            ("cred", RandomNumberGenerator.GetBytes(32)), ("pub", PublicCoseKey())))!;
        await SqlAsync(owner, "UPDATE amdn_identity.devices SET status='credential_active' WHERE tenant_id=@t AND device_id=@d",
            ("t", member.Postman.TenantId), ("d", newDeviceId));
        await SqlAsync(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@t,@u,@d,@p,@bytes)
            """, ("t", member.Postman.TenantId), ("u", member.Postman.UserId), ("d", newDeviceId),
            ("p", CandidateProfile), ("bytes", RandomNumberGenerator.GetBytes(64)));
    }

    private async Task<SeededMember> SeedMemberAsync(string label, Guid? existingTenant = null)
    {
        await using var provisioning = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(provisioning);
        var tenantId = existingTenant ?? await provisioner.CreateTenantAsync();
        var subject = $"{label}-{Guid.NewGuid():N}";
        var postman = await provisioner.EnsureMemberAsync(tenantId, oidc.Issuer, subject);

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

    private static void AssertNoStore(HttpResponseMessage response)
    {
        Assert.True(response.Headers.CacheControl?.NoStore ?? false);
    }

    private static void AssertProblem(HttpResponseMessage response, HttpStatusCode expected)
    {
        Assert.Equal(expected, response.StatusCode);
        AssertNoStore(response);
        var body = ParseJson(response.Content.ReadAsStringAsync().GetAwaiter().GetResult());
        HttpProblemContract.AssertResponse(response, body);
    }

    private static JsonElement ParseJson(string content) => JsonDocument.Parse(content).RootElement.Clone();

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
}
