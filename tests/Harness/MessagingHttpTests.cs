using System.Formats.Cbor;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AMDN.Identity.Membership;
using AMDN.Infrastructure.Identity;
using AMDN.Integration.Tests;
using AMDN.Messaging.Envelopes;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F2.4 opt-in Gateway HTTPS message submission, status and directory tests
// against real disposable PostgreSQL 18 and synthetic OIDC tokens.
public sealed class MessagingHttpTests(OidcFixture oidc) : IClassFixture<OidcFixture>
{
    private const string Rp = "messaging-http.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private readonly RunState _state = RunState.Load();

    private sealed record SeededMember(
        PersonalPostman Postman,
        string Subject,
        Guid DeviceId,
        Guid KeyId,
        byte[] PublicKeyBytes,
        string Address);

    [Fact]
    public async Task DefaultDisabledMessagingRoutesReturn404()
    {
        await using var host = CreateGateway(enabled: false);
        using var client = HttpsClient(host);
        var tenantId = Guid.NewGuid();
        var token = Token("disabled-user", "message.send message.status directory.resolve");

        using var dirResp = await SendAsync(client, HttpMethod.Get, $"/v1/directory/bob@tenant.example?tenant_id={tenantId:D}", token);
        Assert.Equal(HttpStatusCode.NotFound, dirResp.StatusCode);

        using var statusResp = await SendAsync(client, HttpMethod.Get, $"/v1/messages/{Guid.NewGuid():D}/status?tenant_id={tenantId:D}", token);
        Assert.Equal(HttpStatusCode.NotFound, statusResp.StatusCode);

        using var sendResp = await SendAsync(client, HttpMethod.Post, $"/v1/messages?tenant_id={tenantId:D}", token,
            body: "{}"u8.ToArray(), idempotencyKey: "disabled-key-" + Guid.NewGuid().ToString("N"));
        Assert.Equal(HttpStatusCode.NotFound, sendResp.StatusCode);
    }

    [Fact]
    public async Task EmptyProfileAllowlistFailsClosedOverHttps()
    {
        var alice = await SeedMemberAsync("alice-fc");
        var bob = await SeedMemberAsync("bob-fc");
        await GrantAllAsync(alice.Postman);

        await using var host = CreateGateway(enabled: true, profiles: []);
        using var client = HttpsClient(host);

        var dirToken = Token(alice.Subject, "directory.resolve");
        using var dirResp = await SendAsync(client, HttpMethod.Get, $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", dirToken);
        AssertProblem(dirResp, HttpStatusCode.NotFound);

        var sendToken = Token(alice.Subject, "message.send");
        var clientMessageId = Guid.NewGuid();
        var body = BuildSubmissionBody(clientMessageId, Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(48));
        using var sendResp = await SendAsync(client, HttpMethod.Post, $"/v1/messages?tenant_id={alice.Postman.TenantId:D}", sendToken,
            body: body, idempotencyKey: "fc-key-" + Guid.NewGuid().ToString("N"));
        AssertProblem(sendResp, HttpStatusCode.BadRequest);

        await using var owner = await OwnerAsync();
        Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE tenant_id=@t AND client_message_id=@c",
            ("t", alice.Postman.TenantId), ("c", clientMessageId)));
    }

    [Fact]
    public async Task EndToEndTwoTenantDirectorySubmitReplayAndStatusOverHttps()
    {
        var alice = await SeedMemberAsync("alice-e2e");
        var ann = await SeedMemberAsync("ann-e2e", alice.Postman.TenantId);
        var bob = await SeedMemberAsync("bob-e2e");
        await GrantAllAsync(alice.Postman);
        await GrantAllAsync(ann.Postman);
        await GrantAllAsync(bob.Postman);

        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile]);
        using var client = HttpsClient(host);

        // Directory resolution across tenants.
        using (var dirResp = await SendAsync(client, HttpMethod.Get,
            $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "directory.resolve")))
        {
            Assert.Equal(HttpStatusCode.OK, dirResp.StatusCode);
            AssertNoStore(dirResp);
            var entry = ParseJson(await dirResp.Content.ReadAsStringAsync());
            Assert.Equal(bob.Address, entry.GetProperty("address").GetString());
            Assert.Equal(bob.Postman.TenantId, entry.GetProperty("tenant_id").GetGuid());
            Assert.Equal(bob.Postman.UserId, entry.GetProperty("user_id").GetGuid());
            Assert.Equal(bob.Postman.PostmanId, entry.GetProperty("postman_id").GetGuid());
            Assert.Equal(bob.DeviceId, entry.GetProperty("device_id").GetGuid());
            Assert.Equal(bob.KeyId, entry.GetProperty("key_id").GetGuid());
            Assert.Equal(1L, entry.GetProperty("identity_version").GetInt64());
            Assert.Equal(CandidateProfile, entry.GetProperty("encryption_profile").GetString());
            Assert.Equal(MessageSubmissionParser.EncodeBase64Url(bob.PublicKeyBytes), entry.GetProperty("public_key_package").GetString());
        }

        // Seal a real plaintext canary using AEAD before submission.
        var plaintextCanary = "HTTP-CANARY-" + Guid.NewGuid().ToString("N");
        var aesKey = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintextBytes = Encoding.UTF8.GetBytes(plaintextCanary);
        var ciphertext = new byte[plaintextBytes.Length];
        var tag = new byte[16];
        using (var gcm = new AesGcm(aesKey, 16))
            gcm.Encrypt(nonce, plaintextBytes, ciphertext, tag);
        var sealedPayload = new byte[nonce.Length + tag.Length + ciphertext.Length];
        nonce.CopyTo(sealedPayload, 0);
        tag.CopyTo(sealedPayload, nonce.Length);
        ciphertext.CopyTo(sealedPayload, nonce.Length + tag.Length);

        var clientMessageId = Guid.NewGuid();
        var body = BuildSubmissionBody(clientMessageId, Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, sealedPayload);
        var key1 = "http-send-1-" + Guid.NewGuid().ToString("N");
        // Include forged JWT claims and header to prove server derives sender strictly from DB.
        var forgedSendToken = Token(alice.Subject, "message.send", extra: claims =>
        {
            claims["tenant_id"] = bob.Postman.TenantId.ToString("D");
            claims["user_id"] = bob.Postman.UserId.ToString("D");
            claims["role"] = "admin";
        });

        Guid envelopeId;
        string acceptedAt;
        string location;
        using (var sendResp = await SendAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
            forgedSendToken, body: body, idempotencyKey: key1,
            extraHeaders: headers => headers.Add("X-Tenant-Id", bob.Postman.TenantId.ToString("D"))))
        {
            Assert.Equal(HttpStatusCode.Accepted, sendResp.StatusCode);
            AssertNoStore(sendResp);
            Assert.NotNull(sendResp.Headers.Location);
            location = sendResp.Headers.Location.ToString();
            var accepted = ParseJson(await sendResp.Content.ReadAsStringAsync());
            envelopeId = accepted.GetProperty("envelope_id").GetGuid();
            Assert.NotEqual(Guid.Empty, envelopeId);
            Assert.Equal("ACCEPTED", accepted.GetProperty("state").GetString());
            acceptedAt = accepted.GetProperty("accepted_at").GetString()!;
            Assert.EndsWith("Z", acceptedAt, StringComparison.Ordinal);
            Assert.Equal($"/v1/messages/{envelopeId:D}/status?tenant_id={alice.Postman.TenantId:D}", location);
        }

        // Exact-byte replay returns 202 with identical receipt and Location, creating no duplicate rows.
        using (var replayResp = await SendAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "message.send"), body: body, idempotencyKey: key1))
        {
            Assert.Equal(HttpStatusCode.Accepted, replayResp.StatusCode);
            AssertNoStore(replayResp);
            Assert.Equal(location, replayResp.Headers.Location?.ToString());
            var replayed = ParseJson(await replayResp.Content.ReadAsStringAsync());
            Assert.Equal(envelopeId, replayed.GetProperty("envelope_id").GetGuid());
            Assert.Equal(acceptedAt, replayed.GetProperty("accepted_at").GetString());
        }

        // Same key with modified bytes -> 409; different key with same client_message_id -> 409.
        var modifiedBody = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body) + " ");
        using (var diffBytesResp = await SendAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "message.send"), body: modifiedBody, idempotencyKey: key1))
            AssertProblem(diffBytesResp, HttpStatusCode.Conflict);

        using (var dupClientMsgResp = await SendAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "message.send"), body: body, idempotencyKey: "http-send-2-" + Guid.NewGuid().ToString("N")))
            AssertProblem(dupClientMsgResp, HttpStatusCode.Conflict);

        // Follow Location directly to read message status.
        using (var statusResp = await SendAsync(client, HttpMethod.Get, location, Token(alice.Subject, "message.status")))
        {
            Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
            AssertNoStore(statusResp);
            var status = ParseJson(await statusResp.Content.ReadAsStringAsync());
            Assert.Equal(envelopeId, status.GetProperty("envelope_id").GetGuid());
            Assert.Equal("ACCEPTED", status.GetProperty("state").GetString());
            Assert.Equal(1L, status.GetProperty("state_version").GetInt64());
            Assert.Equal(acceptedAt, status.GetProperty("accepted_at").GetString());
            Assert.Equal(acceptedAt, status.GetProperty("updated_at").GetString());
            Assert.False(status.GetProperty("delivered").GetBoolean());
            Assert.Equal("none", status.GetProperty("reason").GetString());
        }

        // Same-tenant peer and foreign tenant cannot read Alice's envelope status.
        using (var annStatus = await SendAsync(client, HttpMethod.Get,
            $"/v1/messages/{envelopeId:D}/status?tenant_id={alice.Postman.TenantId:D}", Token(ann.Subject, "message.status")))
            AssertProblem(annStatus, HttpStatusCode.NotFound);
        using (var bobStatus = await SendAsync(client, HttpMethod.Get,
            $"/v1/messages/{envelopeId:D}/status?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "message.status")))
            AssertProblem(bobStatus, HttpStatusCode.NotFound);

        // Verify stored ciphertext decrypts back to canary and plaintext canary never appears in storage.
        await using var owner = await OwnerAsync();
        Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", envelopeId)));
        Assert.Equal(1L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.outbox_events WHERE envelope_id=@e AND status='pending'", ("e", envelopeId)));
        var stored = (byte[])(await SqlAsync(owner, "SELECT ciphertext FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", envelopeId)))!;
        Assert.Equal(0L, await SqlAsync(owner, "SELECT count(*) FROM amdn_messaging.envelopes WHERE envelope_id=@e AND position(convert_to(@c,'UTF8') IN ciphertext)>0", ("e", envelopeId), ("c", plaintextCanary)));
        var decrypted = new byte[stored.Length - 28];
        using (var gcm = new AesGcm(aesKey, 16))
            gcm.Decrypt(stored.AsSpan(0, 12), stored.AsSpan(28), stored.AsSpan(12, 16), decrypted);
        Assert.Equal(plaintextCanary, Encoding.UTF8.GetString(decrypted));
    }

    [Fact]
    public async Task ScopeSeparationTransportMediaTypeBoundsAndPolicyDenialsConformToProblemContract()
    {
        var alice = await SeedMemberAsync("alice-sec");
        var bob = await SeedMemberAsync("bob-sec");
        await GrantAllAsync(alice.Postman);

        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile]);
        using var httpsClient = HttpsClient(host);
        await using var httpHost = CreateGateway(enabled: true, profiles: [CandidateProfile], https: false);
        using var httpClient = HttpsClient(httpHost);

        var validBody = BuildSubmissionBody(Guid.NewGuid(), Guid.NewGuid(), bob.Address, bob.DeviceId, bob.KeyId, CandidateProfile, RandomNumberGenerator.GetBytes(32));
        var key = "sec-key-" + Guid.NewGuid().ToString("N");

        // Non-HTTPS rejected with 400 Problem + no-store.
        using (var nonHttps = await SendAsync(httpClient, HttpMethod.Get,
            $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "directory.resolve")))
            AssertProblem(nonHttps, HttpStatusCode.BadRequest);

        // Missing token -> 401 Problem + WWW-Authenticate.
        using (var unauth = await SendAsync(httpsClient, HttpMethod.Get,
            $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", token: null))
            AssertProblem(unauth, HttpStatusCode.Unauthorized);

        // Strict scope separation across all three routes.
        using (var wrongSend = await SendAsync(httpsClient, HttpMethod.Post,
            $"/v1/messages?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "message.status directory.resolve postman.read"), body: validBody, idempotencyKey: key))
            AssertProblem(wrongSend, HttpStatusCode.Forbidden);
        using (var wrongStatus = await SendAsync(httpsClient, HttpMethod.Get,
            $"/v1/messages/{Guid.NewGuid():D}/status?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "message.send directory.resolve postman.read")))
            AssertProblem(wrongStatus, HttpStatusCode.Forbidden);
        using (var wrongDir = await SendAsync(httpsClient, HttpMethod.Get,
            $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "message.send message.status postman.read")))
            AssertProblem(wrongDir, HttpStatusCode.Forbidden);

        // Bad query/path/headers -> 400 Problem.
        using (var noTenant = await SendAsync(httpsClient, HttpMethod.Get, $"/v1/directory/{bob.Address}", Token(alice.Subject, "directory.resolve")))
            AssertProblem(noTenant, HttpStatusCode.BadRequest);
        using (var extraQuery = await SendAsync(httpsClient, HttpMethod.Get, $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}&extra=1", Token(alice.Subject, "directory.resolve")))
            AssertProblem(extraQuery, HttpStatusCode.BadRequest);
        using (var badAddress = await SendAsync(httpsClient, HttpMethod.Get, $"/v1/directory/Bob@tenant.example?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "directory.resolve")))
            AssertProblem(badAddress, HttpStatusCode.BadRequest);
        using (var badStatusId = await SendAsync(httpsClient, HttpMethod.Get, $"/v1/messages/not-a-uuid/status?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "message.status")))
            AssertProblem(badStatusId, HttpStatusCode.BadRequest);
        using (var badKey = await SendAsync(httpsClient, HttpMethod.Post, $"/v1/messages?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "message.send"), body: validBody, idempotencyKey: "short"))
            AssertProblem(badKey, HttpStatusCode.BadRequest);

        // Unsupported media types and Content-Encoding -> 415 Problem.
        foreach (var contentType in new[] { "text/plain", "application/problem+json", "application/json; charset=latin1" })
        {
            using var badType = await SendAsync(httpsClient, HttpMethod.Post, $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
                Token(alice.Subject, "message.send"), body: validBody, idempotencyKey: "ct-key-" + Guid.NewGuid().ToString("N"), contentType: contentType);
            AssertProblem(badType, HttpStatusCode.UnsupportedMediaType);
        }
        using (var compressed = await SendAsync(httpsClient, HttpMethod.Post, $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "message.send"), body: validBody, idempotencyKey: "enc-key-" + Guid.NewGuid().ToString("N"), contentEncoding: "gzip"))
            AssertProblem(compressed, HttpStatusCode.UnsupportedMediaType);

        // Oversized body (> 256 KiB) -> 413 Problem.
        var oversized = new byte[EnvelopeValidationPolicy.ContractMaximumBodyBytes + 1];
        Array.Fill(oversized, (byte)'a');
        using (var tooLarge = await SendAsync(httpsClient, HttpMethod.Post, $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "message.send"), body: oversized, idempotencyKey: "big-key-" + Guid.NewGuid().ToString("N")))
            AssertProblem(tooLarge, HttpStatusCode.RequestEntityTooLarge);

        // Recipient receive_enabled=false collapses to 404 on both directory and submit (T13 anti-enumeration).
        await using (var owner = await OwnerAsync())
            await SqlAsync(owner, "UPDATE amdn_identity.postmen SET receive_enabled=false WHERE tenant_id=@t AND postman_id=@p", ("t", bob.Postman.TenantId), ("p", bob.Postman.PostmanId));
        using (var hiddenDir = await SendAsync(httpsClient, HttpMethod.Get, $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "directory.resolve")))
            AssertProblem(hiddenDir, HttpStatusCode.NotFound);
        using (var hiddenSend = await SendAsync(httpsClient, HttpMethod.Post, $"/v1/messages?tenant_id={alice.Postman.TenantId:D}",
            Token(alice.Subject, "message.send"), body: validBody, idempotencyKey: "hid-key-" + Guid.NewGuid().ToString("N")))
            AssertProblem(hiddenSend, HttpStatusCode.NotFound);

        // Missing DB grant -> 403 Problem; foreign tenant -> 404 Problem.
        using (var ungrantedBob = await SendAsync(httpsClient, HttpMethod.Get, $"/v1/directory/{alice.Address}?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "directory.resolve")))
            AssertProblem(ungrantedBob, HttpStatusCode.Forbidden);
        using (var foreignTenant = await SendAsync(httpsClient, HttpMethod.Get, $"/v1/directory/{alice.Address}?tenant_id={alice.Postman.TenantId:D}", Token(bob.Subject, "directory.resolve")))
            AssertProblem(foreignTenant, HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task BudgetsEnforce429AndForeignCallersCannotExhaustTenantQuota()
    {
        var alice = await SeedMemberAsync("alice-rl");
        var bob = await SeedMemberAsync("bob-rl");
        await GrantAllAsync(alice.Postman);
        await GrantAllAsync(bob.Postman);

        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile], rpm: 10, actorRpm: 5, tenantRpm: 2);
        using var client = HttpsClient(host);

        // Foreign caller Bob probing Alice's tenant returns 404 and MUST NOT charge Alice's tenant budget (limit 2).
        for (var i = 0; i < 3; i++)
        {
            using var probe = await SendAsync(client, HttpMethod.Get,
                $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(bob.Subject, "directory.resolve"));
            AssertProblem(probe, HttpStatusCode.NotFound);
        }

        // Alice still has her full tenant budget of 2.
        for (var i = 0; i < 2; i++)
        {
            using var ok = await SendAsync(client, HttpMethod.Get,
                $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "directory.resolve"));
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        // 3rd call for Alice's tenant hits 429 + Retry-After: 60.
        using (var limited = await SendAsync(client, HttpMethod.Get,
            $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "directory.resolve")))
            AssertProblem(limited, HttpStatusCode.TooManyRequests);

        // Bob's own tenant budget is unaffected, and Bob's actor budget (limit 5: 3 probes + 2 valid) trips on his 6th request.
        for (var i = 0; i < 2; i++)
        {
            using var bobOk = await SendAsync(client, HttpMethod.Get,
                $"/v1/directory/{alice.Address}?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "directory.resolve"));
            Assert.Equal(HttpStatusCode.OK, bobOk.StatusCode);
        }
        using (var actorLimited = await SendAsync(client, HttpMethod.Get,
            $"/v1/directory/{alice.Address}?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "directory.resolve")))
            AssertProblem(actorLimited, HttpStatusCode.TooManyRequests);

        // Global budget caps combined requests across distinct actors.
        await using var tightHost = CreateGateway(enabled: true, profiles: [CandidateProfile], rpm: 2, actorRpm: 2, tenantRpm: 2);
        using var tightClient = HttpsClient(tightHost);
        using (var g1 = await SendAsync(tightClient, HttpMethod.Get, $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "directory.resolve")))
            Assert.Equal(HttpStatusCode.OK, g1.StatusCode);
        using (var g2 = await SendAsync(tightClient, HttpMethod.Get, $"/v1/directory/{alice.Address}?tenant_id={bob.Postman.TenantId:D}", Token(bob.Subject, "directory.resolve")))
            Assert.Equal(HttpStatusCode.OK, g2.StatusCode);
        using (var g3 = await SendAsync(tightClient, HttpMethod.Get, $"/v1/directory/{bob.Address}?tenant_id={alice.Postman.TenantId:D}", Token(alice.Subject, "directory.resolve")))
            AssertProblem(g3, HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task BackendUnavailableReturnsGeneric503WithoutLeakingDetails()
    {
        var unreachableConnection = new NpgsqlConnectionStringBuilder(_state.IdentityConnection("messaging"))
        {
            Port = 1,
            Timeout = 1
        }.ConnectionString;
        await using var host = CreateGateway(enabled: true, profiles: [CandidateProfile], connectionStringOverride: unreachableConnection);
        using var client = HttpsClient(host);

        using var response = await SendAsync(client, HttpMethod.Get,
            $"/v1/directory/bob@tenant.example?tenant_id={Guid.NewGuid():D}", Token("unavail-user", "directory.resolve"));
        var text = await response.Content.ReadAsStringAsync();
        AssertProblem(response, HttpStatusCode.ServiceUnavailable, text);
        Assert.DoesNotContain("Password", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Npgsql", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("127.0.0.1", text, StringComparison.OrdinalIgnoreCase);
    }

    private WebApplicationFactory<Program> CreateGateway(
        bool enabled,
        string[]? profiles = null,
        int rpm = 100,
        int actorRpm = 50,
        int tenantRpm = 50,
        string? connectionStringOverride = null,
        bool https = true)
    {
        var settings = new Dictionary<string, string?>();
        if (enabled)
        {
            settings["MessagingApi:Enabled"] = "true";
            settings["MessagingApi:ConnectionString"] = connectionStringOverride ?? _state.IdentityConnection("messaging");
            settings["MessagingApi:MaximumPoolSize"] = "2";
            settings["MessagingApi:RequestsPerMinute"] = rpm.ToString();
            settings["MessagingApi:ActorRequestsPerMinute"] = actorRpm.ToString();
            settings["MessagingApi:TenantRequestsPerMinute"] = tenantRpm.ToString();
            if (profiles is not null)
            {
                for (var i = 0; i < profiles.Length; i++)
                    settings[$"MessagingApi:AllowedEncryptionProfiles:{i}"] = profiles[i];
            }
        }
        return oidc.Application<Program>(settings, https: https);
    }

    private HttpClient HttpsClient(WebApplicationFactory<Program> factory) => oidc.Client(factory);

    private string Token(string subject, string scope, Action<Dictionary<string, object>>? extra = null) =>
        oidc.Token(claims =>
        {
            claims["sub"] = subject;
            claims["scope"] = scope;
            extra?.Invoke(claims);
        });

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        HttpMethod method,
        string path,
        string? token,
        byte[]? body = null,
        string? idempotencyKey = null,
        string contentType = "application/json",
        string? contentEncoding = null,
        Action<HttpRequestHeaders>? extraHeaders = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (idempotencyKey is not null) request.Headers.Add("Idempotency-Key", idempotencyKey);
        extraHeaders?.Invoke(request.Headers);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
            if (contentEncoding is not null) request.Content.Headers.ContentEncoding.Add(contentEncoding);
        }
        return await client.SendAsync(request);
    }

    private static void AssertNoStore(HttpResponseMessage response)
    {
        Assert.True(response.Headers.CacheControl?.NoStore ?? false);
    }

    private static void AssertProblem(HttpResponseMessage response, HttpStatusCode expected, string? rawBody = null)
    {
        Assert.Equal(expected, response.StatusCode);
        AssertNoStore(response);
        var text = rawBody ?? response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        var body = ParseJson(text);
        HttpProblemContract.AssertResponse(response, body);
    }

    private static JsonElement ParseJson(string text)
    {
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.Clone();
    }

    private async Task<SeededMember> SeedMemberAsync(string label, Guid? tenantId = null)
    {
        await using var provisioning = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(provisioning);
        var subject = $"{label}-{Guid.NewGuid():N}";
        var postman = await provisioner.EnsureMemberAsync(tenantId ?? await provisioner.CreateTenantAsync(), oidc.Issuer, subject);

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

    private async Task GrantAllAsync(PersonalPostman postman)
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
        Guid clientMessageId,
        Guid conversationId,
        string recipientAddress,
        Guid expectedDeviceId,
        Guid expectedKeyId,
        string encryptionProfile,
        byte[] ciphertextBytes)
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
                encryption_profile = encryptionProfile,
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
