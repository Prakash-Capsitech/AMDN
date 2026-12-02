using System.Collections.Concurrent;
using System.Diagnostics;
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
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F2.5 exit-gate acceptance across real ts-mls 1.6.4 candidate client crypto,
// Gateway Kestrel HTTPS messaging/directory endpoints and PostgreSQL 18 forced-RLS
// storage + outbox. Keeps E01-E06, A01-A07, Proposed ADRs, P01-P03 and N01/N02 open.
public sealed class F2ExitGateAcceptanceTests(OidcFixture oidc) : IClassFixture<OidcFixture>
{
    private const string Rp = "f2-exit-gate.invalid";
    private const string CandidateProfile = "amdn-mls-candidate/1";
    private readonly RunState _state = RunState.Load();

    [Fact]
    public async Task TwoTenantMlsCandidateExchangeEnforcesOobVerificationKeyRotationAndZeroPlaintextInProviderStorage()
    {
        var logCapture = new LogCaptureProvider();
        await using var probe = NodeMlsProbe.Start();

        // Provision Alice (Tenant A) and Bob (Tenant B) with active WebAuthn devices.
        var (alicePostman, aliceSubject, aliceDeviceId) = await SeedOwnerWithActiveDeviceAsync("alice-f2");
        var (bobPostman, bobSubject, bobDeviceId) = await SeedOwnerWithActiveDeviceAsync("bob-f2");
        var aliceAddress = $"alice.{Guid.NewGuid():N}@tenant-a.example";
        var bobAddress = $"bob.{Guid.NewGuid():N}@tenant-b.example";

        // Generate real ts-mls 1.6.4 KeyPackages on client side; only public bytes cross to server storage.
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
        var aliceClientFp = aliceCreated.GetProperty("fingerprint_hex").GetString()!;
        var bobClientFp = bobCreated.GetProperty("fingerprint_hex").GetString()!;

        // Seed public keys and verify byte-for-byte parity between PostgreSQL server fingerprint and client fingerprint.
        var (aliceKeyId, aliceDbFp) = await SeedMessagingKeyAndAddressAsync(alicePostman, aliceDeviceId, alicePubBytes, aliceAddress);
        var (bobKeyId, bobDbFp) = await SeedMessagingKeyAndAddressAsync(bobPostman, bobDeviceId, bobPubBytes, bobAddress);
        Assert.Equal(aliceClientFp, aliceDbFp);
        Assert.Equal(bobClientFp, bobDbFp);
        await GrantAllMessagingActionsAsync(alicePostman);
        await GrantAllMessagingActionsAsync(bobPostman);

        await using var host = CreateGateway(logCapture);
        using var client = oidc.Client(host);

        // Step 1: Alice resolves Bob via real Gateway HTTPS directory.
        var bobDirEntry = await GetDirectoryOkAsync(client, aliceSubject, alicePostman.TenantId, bobAddress);
        Assert.Equal(bobDeviceId, bobDirEntry.GetProperty("device_id").GetGuid());
        Assert.Equal(bobKeyId, bobDirEntry.GetProperty("key_id").GetGuid());

        // Step 2: First-contact send MUST fail closed before explicit out-of-band fingerprint verification.
        var now = DateTimeOffset.UtcNow;
        var createdAt = now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");
        var expiresAt = now.AddHours(1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");
        var conv1 = Guid.NewGuid().ToString("D");
        var unverified = await probe.CallRawAsync(new
        {
            op = "seal_first",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = bobDirEntry,
            conversationId = conv1,
            clientMessageId = Guid.NewGuid().ToString("D"),
            plaintext = "MUST-NEVER-SEAL-UNVERIFIED",
            createdAt,
            expiresAt
        });
        Assert.False(unverified.GetProperty("ok").GetBoolean());
        Assert.Equal("UnverifiedPeerError", unverified.GetProperty("error_name").GetString());

        // Step 3: Alice verifies Bob's fingerprint out of band; a rogue provider key substitution is rejected.
        await probe.CallAsync(new { op = "trust", name = "alice", address = bobAddress, fingerprintHex = bobClientFp });
        var rogue = await probe.CallAsync(new
        {
            op = "create",
            name = "rogue",
            tenantId = bobPostman.TenantId.ToString("D"),
            userId = bobPostman.UserId.ToString("D"),
            postmanId = bobPostman.PostmanId.ToString("D"),
            deviceId = bobDeviceId.ToString("D"),
            address = bobAddress
        });
        var substitutedDir = JsonSerializer.Deserialize<JsonElement>(JsonSerializer.Serialize(new
        {
            address = bobAddress,
            tenant_id = bobPostman.TenantId.ToString("D"),
            user_id = bobPostman.UserId.ToString("D"),
            postman_id = bobPostman.PostmanId.ToString("D"),
            device_id = bobDeviceId.ToString("D"),
            key_id = bobKeyId.ToString("D"),
            identity_version = 1L,
            encryption_profile = CandidateProfile,
            public_key_package = rogue.GetProperty("public_key_package").GetString()!
        }));
        var substitutedResult = await probe.CallRawAsync(new
        {
            op = "seal_first",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = substitutedDir,
            conversationId = conv1,
            clientMessageId = Guid.NewGuid().ToString("D"),
            plaintext = "MUST-NEVER-SEAL-ROGUE",
            createdAt,
            expiresAt
        });
        Assert.False(substitutedResult.GetProperty("ok").GetBoolean());
        Assert.Equal("PeerIdentityChangedError", substitutedResult.GetProperty("error_name").GetString());

        // Step 4: Alice seals canary1 with real ts-mls 1.6.4 and submits over HTTPS POST /v1/messages.
        var canary1 = "F2-EXIT-CANARY-1-" + Guid.NewGuid().ToString("N");
        var msg1Id = Guid.NewGuid().ToString("D");
        var sealed1 = await probe.CallAsync(new
        {
            op = "seal_first",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = bobDirEntry,
            conversationId = conv1,
            clientMessageId = msg1Id,
            plaintext = canary1,
            createdAt,
            expiresAt
        });
        var body1 = JsonSerializer.SerializeToUtf8Bytes(sealed1.GetProperty("envelope"));
        var key1 = "f2-exit-1-" + Guid.NewGuid().ToString("N");
        var (env1Id, loc1) = await SubmitMessageOkAsync(client, aliceSubject, alicePostman.TenantId, key1, body1);
        var (env1ReplayId, loc1Replay) = await SubmitMessageOkAsync(client, aliceSubject, alicePostman.TenantId, key1, body1);
        Assert.Equal(env1Id, env1ReplayId);
        Assert.Equal(loc1, loc1Replay);
        await AssertStatusAcceptedAsync(client, aliceSubject, loc1, env1Id);

        // Step 5: Offline recipient Bob reads stored ciphertext from PostgreSQL, resolves Alice over HTTPS,
        // fails closed before OOB verification, then verifies Alice and decrypts canary1.
        var storedCiphertext1 = await ReadStoredCiphertextAsync(env1Id);
        var aliceDirEntry = await GetDirectoryOkAsync(client, bobSubject, bobPostman.TenantId, aliceAddress);
        Assert.Equal(aliceKeyId, aliceDirEntry.GetProperty("key_id").GetGuid());

        var bobUnverifiedOpen = await probe.CallRawAsync(new
        {
            op = "open",
            name = "bob",
            expectedSenderAddress = aliceAddress,
            senderEntry = aliceDirEntry,
            conversationId = conv1,
            clientMessageId = msg1Id,
            expiresAt,
            recipientKeyId = bobKeyId.ToString("D"),
            sealedBase64Url = MessageSubmissionParser.EncodeBase64Url(storedCiphertext1)
        });
        Assert.False(bobUnverifiedOpen.GetProperty("ok").GetBoolean());
        Assert.Equal("UnverifiedPeerError", bobUnverifiedOpen.GetProperty("error_name").GetString());

        await probe.CallAsync(new { op = "trust", name = "bob", address = aliceAddress, fingerprintHex = aliceClientFp });
        var opened1 = await probe.CallAsync(new
        {
            op = "open",
            name = "bob",
            expectedSenderAddress = aliceAddress,
            senderEntry = aliceDirEntry,
            conversationId = conv1,
            clientMessageId = msg1Id,
            expiresAt,
            recipientKeyId = bobKeyId.ToString("D"),
            sealedBase64Url = MessageSubmissionParser.EncodeBase64Url(storedCiphertext1)
        });
        Assert.Equal(canary1, opened1.GetProperty("plaintext").GetString());

        // Step 6: Alice sends a follow-up MLS message in the same conversation; Bob decrypts canary2 from storage.
        var canary2 = "F2-EXIT-CANARY-2-" + Guid.NewGuid().ToString("N");
        var msg2Id = Guid.NewGuid().ToString("D");
        var sealed2 = await probe.CallAsync(new
        {
            op = "seal_followup",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = bobDirEntry,
            conversationId = conv1,
            clientMessageId = msg2Id,
            plaintext = canary2,
            createdAt,
            expiresAt
        });
        var body2 = JsonSerializer.SerializeToUtf8Bytes(sealed2.GetProperty("envelope"));
        var (env2Id, _) = await SubmitMessageOkAsync(client, aliceSubject, alicePostman.TenantId, "f2-exit-2-" + Guid.NewGuid().ToString("N"), body2);
        var storedCiphertext2 = await ReadStoredCiphertextAsync(env2Id);
        var opened2 = await probe.CallAsync(new
        {
            op = "open",
            name = "bob",
            expectedSenderAddress = aliceAddress,
            senderEntry = aliceDirEntry,
            conversationId = conv1,
            clientMessageId = msg2Id,
            expiresAt,
            recipientKeyId = bobKeyId.ToString("D"),
            sealedBase64Url = MessageSubmissionParser.EncodeBase64Url(storedCiphertext2)
        });
        Assert.Equal(canary2, opened2.GetProperty("plaintext").GetString());

        // Step 7: Bob replaces his device (revoking old device + cascading old key revocation) and binds a new MLS key.
        var bob2DeviceId = await ReplaceDeviceAsync(bobPostman, bobDeviceId);
        var bob2Created = await probe.CallAsync(new
        {
            op = "create",
            name = "bob2",
            tenantId = bobPostman.TenantId.ToString("D"),
            userId = bobPostman.UserId.ToString("D"),
            postmanId = bobPostman.PostmanId.ToString("D"),
            deviceId = bob2DeviceId.ToString("D"),
            address = bobAddress
        });
        var bob2PubBytes = DecodeBase64Url(bob2Created.GetProperty("public_key_package").GetString()!);
        var bob2ClientFp = bob2Created.GetProperty("fingerprint_hex").GetString()!;
        var (bob2KeyId, bob2DbFp) = await SeedMessagingKeyOnlyAsync(bobPostman, bob2DeviceId, bob2PubBytes);
        Assert.Equal(bob2ClientFp, bob2DbFp);

        // Sending with Bob's stale (device_id, key_id) fails with 409 Conflict at Gateway.
        var staleMsg = await probe.CallAsync(new
        {
            op = "seal_followup",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = bobDirEntry,
            conversationId = conv1,
            clientMessageId = Guid.NewGuid().ToString("D"),
            plaintext = "STALE-TARGET-409",
            createdAt,
            expiresAt
        });
        using (var staleResp = await SendHttpAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={alicePostman.TenantId:D}",
            Token(aliceSubject, "message.send"),
            JsonSerializer.SerializeToUtf8Bytes(staleMsg.GetProperty("envelope")),
            "f2-stale-" + Guid.NewGuid().ToString("N")))
        {
            Assert.Equal(HttpStatusCode.Conflict, staleResp.StatusCode);
        }

        // Alice resolves Bob's updated directory entry; client refuses to send until OOB re-verification!
        var bob2DirEntry = await GetDirectoryOkAsync(client, aliceSubject, alicePostman.TenantId, bobAddress);
        Assert.Equal(bob2DeviceId, bob2DirEntry.GetProperty("device_id").GetGuid());
        Assert.Equal(bob2KeyId, bob2DirEntry.GetProperty("key_id").GetGuid());

        var conv2 = Guid.NewGuid().ToString("D");
        var unverifiedRotated = await probe.CallRawAsync(new
        {
            op = "seal_first",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = bob2DirEntry,
            conversationId = conv2,
            clientMessageId = Guid.NewGuid().ToString("D"),
            plaintext = "MUST-REVERIFY-AFTER-ROTATION",
            createdAt,
            expiresAt
        });
        Assert.False(unverifiedRotated.GetProperty("ok").GetBoolean());
        Assert.Equal("PeerIdentityChangedError", unverifiedRotated.GetProperty("error_name").GetString());

        // After explicit OOB re-verification of bob2's new fingerprint:
        // (a) old session cannot carry across replacement; (b) fresh conversation succeeds end-to-end!
        await probe.CallAsync(new { op = "trust", name = "alice", address = bobAddress, fingerprintHex = bob2ClientFp });
        var oldSessionReuse = await probe.CallRawAsync(new
        {
            op = "seal_followup",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = bob2DirEntry,
            conversationId = conv1,
            clientMessageId = Guid.NewGuid().ToString("D"),
            plaintext = "NO-OLD-SESSION-REUSE",
            createdAt,
            expiresAt
        });
        Assert.False(oldSessionReuse.GetProperty("ok").GetBoolean());
        Assert.Equal("PeerIdentityChangedError", oldSessionReuse.GetProperty("error_name").GetString());

        var canary3 = "F2-EXIT-CANARY-3-" + Guid.NewGuid().ToString("N");
        var msg3Id = Guid.NewGuid().ToString("D");
        var sealed3 = await probe.CallAsync(new
        {
            op = "seal_first",
            name = "alice",
            expectedRecipientAddress = bobAddress,
            recipientEntry = bob2DirEntry,
            conversationId = conv2,
            clientMessageId = msg3Id,
            plaintext = canary3,
            createdAt,
            expiresAt
        });
        var body3 = JsonSerializer.SerializeToUtf8Bytes(sealed3.GetProperty("envelope"));
        var (env3Id, loc3) = await SubmitMessageOkAsync(client, aliceSubject, alicePostman.TenantId, "f2-exit-3-" + Guid.NewGuid().ToString("N"), body3);
        await AssertStatusAcceptedAsync(client, aliceSubject, loc3, env3Id);

        var storedCiphertext3 = await ReadStoredCiphertextAsync(env3Id);
        await probe.CallAsync(new { op = "trust", name = "bob2", address = aliceAddress, fingerprintHex = aliceClientFp });
        var opened3 = await probe.CallAsync(new
        {
            op = "open",
            name = "bob2",
            expectedSenderAddress = aliceAddress,
            senderEntry = aliceDirEntry,
            conversationId = conv2,
            clientMessageId = msg3Id,
            expiresAt,
            recipientKeyId = bob2KeyId.ToString("D"),
            sealedBase64Url = MessageSubmissionParser.EncodeBase64Url(storedCiphertext3)
        });
        Assert.Equal(canary3, opened3.GetProperty("plaintext").GetString());

        // Step 8: F2 EXIT GATE — assert zero occurrences of all plaintext canaries across
        // PostgreSQL message storage, outbox, audit tables and Gateway logs.
        await AssertZeroPlaintextInProviderStorageAndLogsAsync(
            [canary1, canary2, canary3],
            [env1Id, env2Id, env3Id],
            logCapture.Snapshot());
    }

    private async Task AssertZeroPlaintextInProviderStorageAndLogsAsync(string[] canaries, Guid[] envelopeIds, string[] logs)
    {
        // Confirm log capture observed real Gateway activity so the no-plaintext log check is non-vacuous.
        Assert.NotEmpty(logs);
        await using var owner = await OwnerAsync();
        Assert.Equal((long)envelopeIds.Length, await SqlAsync(owner,
            "SELECT count(*) FROM amdn_messaging.envelopes WHERE envelope_id = ANY(@ids)", ("ids", envelopeIds)));
        Assert.Equal((long)envelopeIds.Length, await SqlAsync(owner,
            "SELECT count(*) FROM amdn_messaging.outbox_events WHERE envelope_id = ANY(@ids) AND status='pending'", ("ids", envelopeIds)));

        var allTextRows = new List<string>();
        foreach (var query in new[]
        {
            "SELECT row_to_json(t)::text FROM amdn_messaging.envelopes t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.delivery_events t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.outbox_events t WHERE envelope_id = ANY(@ids)",
            "SELECT row_to_json(t)::text FROM amdn_messaging.message_commands t WHERE envelope_id = ANY(@ids)"
        })
        {
            await using var cmd = new NpgsqlCommand(query, owner);
            cmd.Parameters.AddWithValue("ids", envelopeIds);
            await using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync()) allTextRows.Add(reader.GetString(0));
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
            while (await reader.ReadAsync()) allTextRows.Add(reader.GetString(0));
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

            foreach (var needle in encodings)
            {
                Assert.DoesNotContain(allTextRows, row => row.Contains(needle, StringComparison.OrdinalIgnoreCase));
                Assert.DoesNotContain(logs, line => line.Contains(needle, StringComparison.OrdinalIgnoreCase));
            }
        }
    }

    private WebApplicationFactory<Program> CreateGateway(LogCaptureProvider logCapture)
    {
        var settings = new Dictionary<string, string?>
        {
            ["MessagingApi:Enabled"] = "true",
            ["MessagingApi:ConnectionString"] = _state.IdentityConnection("messaging"),
            ["MessagingApi:MaximumPoolSize"] = "2",
            ["MessagingApi:RequestsPerMinute"] = "100",
            ["MessagingApi:ActorRequestsPerMinute"] = "50",
            ["MessagingApi:TenantRequestsPerMinute"] = "50",
            ["MessagingApi:AllowedEncryptionProfiles:0"] = CandidateProfile
        };
        return oidc.Application<Program>(settings, https: true, configure: services =>
            services.AddLogging(logging => logging.AddProvider(logCapture)));
    }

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
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return doc.RootElement.Clone();
    }

    private async Task<(Guid EnvelopeId, string Location)> SubmitMessageOkAsync(
        HttpClient client, string subject, Guid tenantId, string idempotencyKey, byte[] body)
    {
        using var resp = await SendHttpAsync(client, HttpMethod.Post,
            $"/v1/messages?tenant_id={tenantId:D}", Token(subject, "message.send"), body, idempotencyKey);
        Assert.Equal(HttpStatusCode.Accepted, resp.StatusCode);
        Assert.True(resp.Headers.CacheControl?.NoStore ?? false);
        Assert.NotNull(resp.Headers.Location);
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        return (doc.RootElement.GetProperty("envelope_id").GetGuid(), resp.Headers.Location.ToString());
    }

    private async Task AssertStatusAcceptedAsync(HttpClient client, string subject, string location, Guid expectedEnvelopeId)
    {
        using var resp = await SendHttpAsync(client, HttpMethod.Get, location, Token(subject, "message.status"));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.True(resp.Headers.CacheControl?.NoStore ?? false);
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        Assert.Equal(expectedEnvelopeId, doc.RootElement.GetProperty("envelope_id").GetGuid());
        Assert.Equal("ACCEPTED", doc.RootElement.GetProperty("state").GetString());
        Assert.Equal(1L, doc.RootElement.GetProperty("state_version").GetInt64());
        Assert.False(doc.RootElement.GetProperty("delivered").GetBoolean());
        Assert.Equal("none", doc.RootElement.GetProperty("reason").GetString());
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
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        return await client.SendAsync(request);
    }

    private async Task<byte[]> ReadStoredCiphertextAsync(Guid envelopeId)
    {
        await using var owner = await OwnerAsync();
        return (byte[])(await SqlAsync(owner, "SELECT ciphertext FROM amdn_messaging.envelopes WHERE envelope_id=@e", ("e", envelopeId)))!;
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

    private async Task<Guid> ReplaceDeviceAsync(PersonalPostman postman, Guid oldDeviceId)
    {
        await using var owner = await OwnerAsync();
        await SqlAsync(owner, "UPDATE amdn_identity.devices SET status='revoked' WHERE tenant_id=@t AND device_id=@d",
            ("t", postman.TenantId), ("d", oldDeviceId));
        var newDeviceId = (Guid)(await SqlAsync(owner, """
            INSERT INTO amdn_identity.devices(tenant_id,user_id,rp_id,configuration_version,credential_id,public_key_cose,backup_eligible,backup_state,sign_count)
            VALUES(@t,@u,@rp,1,@cred,@pub,false,false,0) RETURNING device_id
            """, ("t", postman.TenantId), ("u", postman.UserId), ("rp", Rp),
            ("cred", RandomNumberGenerator.GetBytes(32)), ("pub", PublicCoseKey())))!;
        await SqlAsync(owner, "UPDATE amdn_identity.devices SET status='credential_active' WHERE tenant_id=@t AND device_id=@d",
            ("t", postman.TenantId), ("d", newDeviceId));
        return newDeviceId;
    }

    private async Task<(Guid KeyId, string FingerprintHex)> SeedMessagingKeyAndAddressAsync(
        PersonalPostman postman, Guid deviceId, byte[] publicKeyBytes, string address)
    {
        var result = await SeedMessagingKeyOnlyAsync(postman, deviceId, publicKeyBytes);
        await using var owner = await OwnerAsync();
        await SqlAsync(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@t,@u,@p,@a)
            """, ("t", postman.TenantId), ("u", postman.UserId), ("p", postman.PostmanId), ("a", address));
        return result;
    }

    private async Task<(Guid KeyId, string FingerprintHex)> SeedMessagingKeyOnlyAsync(
        PersonalPostman postman, Guid deviceId, byte[] publicKeyBytes)
    {
        await using var owner = await OwnerAsync();
        var keyId = (Guid)(await SqlAsync(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@t,@u,@d,@p,@bytes) RETURNING key_id
            """, ("t", postman.TenantId), ("u", postman.UserId), ("d", deviceId),
            ("p", CandidateProfile), ("bytes", publicKeyBytes)))!;
        var fp = (byte[])(await SqlAsync(owner, "SELECT key_fingerprint FROM amdn_identity.identity_key_records WHERE key_id=@k", ("k", keyId)))!;
        return (keyId, Convert.ToHexStringLower(fp));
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

    private static byte[] DecodeBase64Url(string text)
    {
        var padded = text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - text.Length % 4) % 4);
        return Convert.FromBase64String(padded);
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
                        {
                            sb.Append(" | ").Append(pair.Key).Append('=').Append(pair.Value);
                        }
                    }
                    else if (scope is System.Collections.IDictionary dict)
                    {
                        foreach (System.Collections.DictionaryEntry entry in dict)
                        {
                            sb.Append(" | ").Append(entry.Key).Append('=').Append(entry.Value);
                        }
                    }
                    else if (scope is not null)
                    {
                        sb.Append(" | scope=").Append(scope);
                    }
                }, builder);
                if (exception is not null)
                {
                    builder.Append(" | exception=").Append(exception);
                }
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
            var response = await CallRawAsync(payload);
            Assert.True(response.GetProperty("ok").GetBoolean(),
                "MLS probe call failed: " + (response.TryGetProperty("error_name", out var err) ? err.GetString() : "unknown"));
            return response;
        }

        public async Task<JsonElement> CallRawAsync(object payload)
        {
            await _process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(payload));
            await _process.StandardInput.FlushAsync();
            var line = await _process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20))
                ?? throw new InvalidOperationException("Node MLS probe exited unexpectedly.");
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.Clone();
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
