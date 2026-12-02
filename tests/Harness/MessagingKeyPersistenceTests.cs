using System.Formats.Cbor;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using AMDN.Identity.Authentication;
using AMDN.Identity.Devices;
using AMDN.Identity.Membership;
using AMDN.Infrastructure.Identity;
using AMDN.Integration.Tests;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// Migration-owner writes in these tests are synthetic storage setup, NOT a deployed
// key-binding ceremony, directory API or production cryptography approval.
public sealed class MessagingKeyPersistenceTests(OidcFixture oidc) : IClassFixture<OidcFixture>
{
    private const string Issuer = "https://messaging-key-storage.invalid";
    private const string Rp = "messaging-key-storage.invalid";
    private const string Profile = "amdn-mls-candidate/1";
    private const string EnrollmentProfile = "amdn-webauthn-enrollment/1";
    private const string Acr = "urn:amdn:test:strong";
    private readonly RunState _state = RunState.Load();

    private NpgsqlDataSource Runtime() => IdentityDatabase.RuntimePool(_state.IdentityConnection("runtime"), 1);
    private static ClaimsPrincipal Caller(string subject, string issuer = Issuer) =>
        new(new ClaimsIdentity([new("iss", issuer), new("sub", subject)], IdentityAuthentication.Scheme));

    [Fact]
    public async Task ScopedReadsIsolateTenantsAndUsersAndReuseSizeOnePoolWithoutContextLeak()
    {
        var (alice, aSub) = await Person();
        var (ann, annSub) = await Person(alice.TenantId);
        var (bob, bSub) = await Person();
        var aDevice = await SeedActiveDevice(alice);
        var annDevice = await SeedActiveDevice(ann);
        var bDevice = await SeedActiveDevice(bob);
        var aBytes = RandomNumberGenerator.GetBytes(64);
        var annBytes = RandomNumberGenerator.GetBytes(64);
        var bBytes = RandomNumberGenerator.GetBytes(64);
        var aKey = await SeedKey(alice, aDevice, aBytes);
        var annKey = await SeedKey(ann, annDevice, annBytes);
        var bKey = await SeedKey(bob, bDevice, bBytes);
        var aAddr = $"alice.{Guid.NewGuid():N}@tenant-a.example";
        var annAddr = $"ann.{Guid.NewGuid():N}@tenant-a.example";
        var bAddr = $"bob.{Guid.NewGuid():N}@tenant-b.example";
        await SeedAddress(alice, aAddr);
        await SeedAddress(ann, annAddr);
        await SeedAddress(bob, bAddr);

        await using var runtime = Runtime();
        var store = new MessagingKeyStore(runtime);
        int pid;
        await using (var initial = await runtime.OpenConnectionAsync())
            pid = (int)(await Sql(initial, "SELECT pg_backend_pid()"))!;

        foreach (var (person, subject, device, keyId, bytes, addr) in new[]
        {
            (alice, aSub, aDevice, aKey, aBytes, aAddr),
            (ann, annSub, annDevice, annKey, annBytes, annAddr),
            (bob, bSub, bDevice, bKey, bBytes, bAddr),
            (alice, aSub, aDevice, aKey, aBytes, aAddr)
        })
        {
            var expectedFingerprint = MessagingKeyFingerprint.Compute(person.TenantId, person.UserId, device, Profile, bytes);
            var byId = await store.ReadKeyAsync(Caller(subject), person.TenantId, keyId);
            Assert.NotNull(byId);
            Assert.Equal(person.UserId, byId.UserId);
            Assert.Equal(device, byId.DeviceId);
            Assert.Equal(Profile, byId.Profile);
            Assert.Equal("active", byId.Status);
            Assert.Equal(bytes, byId.PublicKeyBytes.ToArray());
            Assert.Equal(expectedFingerprint, byId.KeyFingerprint.ToArray());
            Assert.Null(byId.RevokedAt);

            var active = await store.ReadActiveKeyAsync(Caller(subject), person.TenantId);
            Assert.NotNull(active);
            Assert.Equal(keyId, active.KeyId);

            var address = await store.ReadAddressAsync(Caller(subject), person.TenantId, addr);
            Assert.NotNull(address);
            Assert.Equal(person.PostmanId, address.PostmanId);
            Assert.Equal("active", address.Status);

            await using var clean = await runtime.OpenConnectionAsync();
            Assert.Equal(pid, await Sql(clean, "SELECT pg_backend_pid()"));
            Assert.Equal(0L, await Sql(clean, "SELECT count(key_id) FROM amdn_identity.identity_key_records"));
            Assert.Equal(0L, await Sql(clean, "SELECT count(address_id) FROM amdn_identity.communication_addresses"));
            foreach (var setting in new[] { "amdn.tenant_id", "amdn.user_id", "amdn.issuer", "amdn.subject" })
                Assert.Equal(DBNull.Value, await Sql(clean, "SELECT nullif(current_setting(@s,true),'')", ("s", setting)));
        }

        // Cross-user (same tenant), cross-tenant, untrusted principal, duplicate sub, and invalid address all return null.
        Assert.Null(await store.ReadKeyAsync(Caller(aSub), alice.TenantId, annKey));
        Assert.Null(await store.ReadKeyAsync(Caller(aSub), bob.TenantId, bKey));
        Assert.Null(await store.ReadAddressAsync(Caller(aSub), alice.TenantId, annAddr));
        Assert.Null(await store.ReadAddressAsync(Caller(aSub), bob.TenantId, bAddr));
        Assert.Null(await store.ReadAddressAsync(Caller(aSub), alice.TenantId, aAddr.ToUpperInvariant()));
        Assert.Null(await store.ReadActiveKeyAsync(new ClaimsPrincipal(), alice.TenantId));
        Assert.Null(await store.ReadActiveKeyAsync(new ClaimsPrincipal(new ClaimsIdentity([new("iss", Issuer), new("sub", aSub)], "untrusted")), alice.TenantId));
        var dup = Caller(aSub);
        ((ClaimsIdentity)dup.Identity!).AddClaim(new("sub", aSub));
        Assert.Null(await store.ReadActiveKeyAsync(dup, alice.TenantId));
    }

    [Theory]
    [InlineData("tenants")]
    [InlineData("users")]
    [InlineData("memberships")]
    [InlineData("postmen")]
    public async Task InactiveOwnerComponentsHideKeysAndAddresses(string table)
    {
        var (person, subject) = await Person();
        var device = await SeedActiveDevice(person);
        var key = await SeedKey(person, device, RandomNumberGenerator.GetBytes(32));
        var addr = $"inactive.{Guid.NewGuid():N}@tenant.example";
        await SeedAddress(person, addr);

        await using var runtime = Runtime();
        var store = new MessagingKeyStore(runtime);
        Assert.NotNull(await store.ReadActiveKeyAsync(Caller(subject), person.TenantId));
        Assert.NotNull(await store.ReadAddressAsync(Caller(subject), person.TenantId, addr));

        await using var owner = await Owner();
        await Sql(owner, $"UPDATE amdn_identity.{table} SET status='suspended' WHERE tenant_id=@tenant", ("tenant", person.TenantId));

        Assert.Null(await store.ReadKeyAsync(Caller(subject), person.TenantId, key));
        Assert.Null(await store.ReadActiveKeyAsync(Caller(subject), person.TenantId));
        Assert.Null(await store.ReadAddressAsync(Caller(subject), person.TenantId, addr));
    }

    [Fact]
    public async Task KeyAndAddressConstraintsEnforceActiveDeviceImmutabilityUniquenessAndRetention()
    {
        var (alice, aSub) = await Person();
        var (bob, _) = await Person();
        var pendingDevice = await SeedDevice(alice, active: false);
        var activeDevice = await SeedActiveDevice(alice);
        var bobDevice = await SeedActiveDevice(bob);
        var keyBytes = RandomNumberGenerator.GetBytes(48);

        await using var owner = await Owner();
        // Pending device cannot receive a messaging key.
        await Denied(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@tenant,@user,@device,@profile,@bytes)
            """, "23514", ("tenant", alice.TenantId), ("user", alice.UserId), ("device", pendingDevice), ("profile", Profile), ("bytes", keyBytes));

        // Cross-tenant/cross-user device reference is rejected before insert (and backed by composite FK).
        await Denied(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@tenant,@user,@device,@profile,@bytes)
            """, "23514", ("tenant", alice.TenantId), ("user", alice.UserId), ("device", bobDevice), ("profile", Profile), ("bytes", keyBytes));

        // Caller-supplied forged fingerprint is overwritten by the server trigger.
        var forgedFingerprint = new byte[32];
        var keyId = (Guid)(await Sql(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes,key_fingerprint)
            VALUES(@tenant,@user,@device,@profile,@bytes,@fp) RETURNING key_id
            """, ("tenant", alice.TenantId), ("user", alice.UserId), ("device", activeDevice), ("profile", Profile), ("bytes", keyBytes), ("fp", forgedFingerprint)))!;
        var storedFp = (byte[])(await Sql(owner, "SELECT key_fingerprint FROM amdn_identity.identity_key_records WHERE key_id=@id", ("id", keyId)))!;
        Assert.Equal(MessagingKeyFingerprint.Compute(alice.TenantId, alice.UserId, activeDevice, Profile, keyBytes), storedFp);
        Assert.NotEqual(forgedFingerprint, storedFp);

        // At most one active key per owner.
        await Denied(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@tenant,@user,@device,@profile,@bytes)
            """, "23505", ("tenant", alice.TenantId), ("user", alice.UserId), ("device", activeDevice), ("profile", Profile), ("bytes", RandomNumberGenerator.GetBytes(48)));

        // Cross-tenant public key reuse is rejected.
        await Denied(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@tenant,@user,@device,@profile,@bytes)
            """, "23505", ("tenant", bob.TenantId), ("user", bob.UserId), ("device", bobDevice), ("profile", Profile), ("bytes", keyBytes));

        // Immutable columns, DELETE and TRUNCATE are rejected.
        foreach (var assignment in new[] { "profile='amdn-mls-candidate/2'", "public_key_bytes=decode(''||repeat('aa',32),'hex')", "key_fingerprint=decode(''||repeat('bb',32),'hex')" })
            await Denied(owner, $"UPDATE amdn_identity.identity_key_records SET {assignment} WHERE key_id=@id", "23514", ("id", keyId));
        await Denied(owner, "DELETE FROM amdn_identity.identity_key_records WHERE key_id=@id", "23514", ("id", keyId));
        await Denied(owner, "TRUNCATE amdn_identity.identity_key_records", "0A000");
        await Denied(owner, "TRUNCATE amdn_identity.identity_key_records CASCADE", "23514");

        // Revocation is terminal, advances record_version, sets revoked_at, and still blocks public-key reuse.
        await Sql(owner, "UPDATE amdn_identity.identity_key_records SET status='revoked' WHERE key_id=@id", ("id", keyId));
        Assert.Equal(2L, await Sql(owner, "SELECT record_version FROM amdn_identity.identity_key_records WHERE key_id=@id", ("id", keyId)));
        await Denied(owner, "UPDATE amdn_identity.identity_key_records SET status='active' WHERE key_id=@id", "23514", ("id", keyId));
        await Denied(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@tenant,@user,@device,@profile,@bytes)
            """, "23505", ("tenant", bob.TenantId), ("user", bob.UserId), ("device", bobDevice), ("profile", Profile), ("bytes", keyBytes));

        // Communication address syntax, uniqueness, retention after revocation (no reassignment), immutability and FK checks.
        var addr = $"retained.{Guid.NewGuid():N}@tenant-a.example";
        var addrId = await SeedAddress(alice, addr);
        await Denied(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@tenant,@user,@postman,'INVALID@EXAMPLE.COM')
            """, "23514", ("tenant", bob.TenantId), ("user", bob.UserId), ("postman", bob.PostmanId));
        await Denied(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@tenant,@user,@postman,@addr)
            """, "23514", ("tenant", alice.TenantId), ("user", alice.UserId), ("postman", bob.PostmanId), ("addr", $"bad.{Guid.NewGuid():N}@tenant.example"));
        await Denied(owner, "DELETE FROM amdn_identity.communication_addresses WHERE address_id=@id", "23514", ("id", addrId));
        await Denied(owner, "TRUNCATE amdn_identity.communication_addresses", "0A000");
        await Denied(owner, "TRUNCATE amdn_identity.communication_addresses CASCADE", "23514");

        // Revoking Alice's address still blocks Bob from claiming it.
        await Sql(owner, "UPDATE amdn_identity.communication_addresses SET status='revoked' WHERE address_id=@id", ("id", addrId));
        await Denied(owner, "UPDATE amdn_identity.communication_addresses SET status='active' WHERE address_id=@id", "23514", ("id", addrId));
        await Denied(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@tenant,@user,@postman,@addr)
            """, "23505", ("tenant", bob.TenantId), ("user", bob.UserId), ("postman", bob.PostmanId), ("addr", addr));

        // Alice can read her retained revoked key and address, while ReadActiveKeyAsync returns null.
        await using var runtime = Runtime();
        var store = new MessagingKeyStore(runtime);
        Assert.Null(await store.ReadActiveKeyAsync(Caller(aSub), alice.TenantId));
        Assert.Equal("revoked", (await store.ReadKeyAsync(Caller(aSub), alice.TenantId, keyId))!.Status);
        Assert.Equal("revoked", (await store.ReadAddressAsync(Caller(aSub), alice.TenantId, addr))!.Status);
    }

    [Theory]
    [InlineData(32)]
    [InlineData(4096)]
    public async Task PublicKeyBytesRoundTripAndCannotBeReusedAcrossProfilesOwnersOrRevocation(int byteCount)
    {
        var (alice, subject) = await Person();
        var (ann, _) = await Person(alice.TenantId);
        var (bob, _) = await Person();
        var aliceDevice = await SeedActiveDevice(alice);
        var annDevice = await SeedActiveDevice(ann);
        var bobDevice = await SeedActiveDevice(bob);
        var bytes = RandomNumberGenerator.GetBytes(byteCount);
        var keyId = await SeedKey(alice, aliceDevice, bytes);

        await using var runtime = Runtime();
        var store = new MessagingKeyStore(runtime);
        var stored = await store.ReadKeyAsync(Caller(subject), alice.TenantId, keyId);
        Assert.NotNull(stored);
        Assert.Equal(bytes, stored.PublicKeyBytes.ToArray());
        Assert.Equal(bytes, (await store.ReadActiveKeyAsync(Caller(subject), alice.TenantId))!.PublicKeyBytes.ToArray());

        await using var owner = await Owner();
        foreach (var status in new[] { "active", "revoked" })
        {
            if (status == "revoked")
                await Sql(owner, "UPDATE amdn_identity.identity_key_records SET status='revoked' WHERE key_id=@id", ("id", keyId));

            foreach (var (person, device) in new[] { (ann, annDevice), (bob, bobDevice) })
            {
                foreach (var profile in new[] { Profile, "amdn-mls-candidate/2" })
                {
                    var error = await Assert.ThrowsAsync<PostgresException>(() => Sql(owner, """
                        INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
                        VALUES(@tenant,@user,@device,@profile,@bytes)
                        """, ("tenant", person.TenantId), ("user", person.UserId), ("device", device), ("profile", profile), ("bytes", bytes)));
                    Assert.Equal("23505", error.SqlState);
                    Assert.Equal("identity_keys_public_key_sha256", error.ConstraintName);
                }
            }
        }

        var retained = await store.ReadKeyAsync(Caller(subject), alice.TenantId, keyId);
        Assert.NotNull(retained);
        Assert.Equal("revoked", retained.Status);
        Assert.Equal(bytes, retained.PublicKeyBytes.ToArray());
        Assert.Null(await store.ReadActiveKeyAsync(Caller(subject), alice.TenantId));
        var replacementBytes = RandomNumberGenerator.GetBytes(byteCount);
        var replacementId = await SeedKey(alice, aliceDevice, replacementBytes);
        var replacement = await store.ReadActiveKeyAsync(Caller(subject), alice.TenantId);
        Assert.NotNull(replacement);
        Assert.Equal(replacementId, replacement.KeyId);
        Assert.Equal(replacementBytes, replacement.PublicKeyBytes.ToArray());
    }

    [Fact]
    public async Task WebAuthnDeviceReplacementAndRevocationAtomicallyRevokeBoundMessagingKeys()
    {
        await using var provPool = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(provPool);
        var subject = "f21-webauthn-" + Guid.NewGuid().ToString("N");
        var member = await provisioner.EnsureMemberAsync(await provisioner.CreateTenantAsync(), oidc.Issuer, subject);
        var configId = Guid.NewGuid();
        await using (var owner = await Owner())
        {
            Assert.Equal("ok", JsonSerializer.Deserialize<JsonElement>((string)(await Sql(owner,
                "SELECT amdn_identity.administer_device_configuration(@cmd,@cfg,0,'ceremony.invalid','https://ceremony.invalid',ARRAY['urn:amdn:test:strong'],900,true,'f21-fixture')",
                ("cmd", Guid.NewGuid()), ("cfg", configId)))!).GetProperty("outcome").GetString());
            Assert.Equal("ok", JsonSerializer.Deserialize<JsonElement>((string)(await Sql(owner,
                "SELECT amdn_identity.administer_device_grant(@cmd,@tenant,@user,@postman,'grant.issue',0,clock_timestamp()+interval '1 hour','f21-fixture')",
                ("cmd", Guid.NewGuid()), ("tenant", member.TenantId), ("user", member.UserId), ("postman", member.PostmanId)))!).GetProperty("outcome").GetString());
        }

        await using var gateway = oidc.Application<Program>(new Dictionary<string, string?>
        {
            ["Authentication:DeviceStepUp:Enabled"] = "true",
            ["Authentication:DeviceStepUp:AllowedAcrValues:0"] = Acr,
            ["Authentication:DeviceStepUp:MaximumAgeSeconds"] = "120",
            ["EnrollmentApi:Enabled"] = "true",
            ["EnrollmentApi:ConnectionString"] = _state.IdentityConnection("enrollment"),
            ["EnrollmentApi:ConfigurationId"] = configId.ToString("D"),
            ["EnrollmentApi:Origin"] = "https://ceremony.invalid",
            ["EnrollmentApi:MaximumPoolSize"] = "1",
            ["EnrollmentApi:RequestsPerMinute"] = "100",
            ["EnrollmentApi:ActorRequestsPerMinute"] = "100",
            ["EnrollmentApi:TenantRequestsPerMinute"] = "100",
            ["EnrollmentApi:MaximumConcurrentProofs"] = "1"
        });
        using var client = oidc.Client(gateway);
        using var firstWebAuthn = new SyntheticWebAuthn();
        using var secondWebAuthn = new SyntheticWebAuthn();
        var token = oidc.Token(p =>
        {
            p["sub"] = subject;
            p["scope"] = "device.manage";
            p["acr"] = Acr;
            p["auth_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1;
        });

        // 1. Enroll Device 1 via real Gateway HTTPS WebAuthn flow and bind Messaging Key 1 to Device 1.
        var begin1 = await PostOk(client, $"/v1/device-enrollments?tenant_id={member.TenantId:D}", token,
            JsonSerializer.SerializeToUtf8Bytes(new { profile = EnrollmentProfile, expected_identity_version = 1, replace_device_id = (Guid?)null }));
        var id1 = begin1.GetProperty("ceremony_id").GetGuid();
        var cand1 = await PostOk(client, $"/v1/device-enrollments/{id1:D}/registration?tenant_id={member.TenantId:D}", token,
            firstWebAuthn.Response(Challenge(begin1), registration: true));
        var done1 = await PostOk(client, $"/v1/device-enrollments/{id1:D}/candidate-proof?tenant_id={member.TenantId:D}", token,
            firstWebAuthn.Response(Challenge(cand1), registration: false));
        var device1 = done1.GetProperty("device_id").GetGuid();
        var msgKey1 = await SeedKey(member, device1, RandomNumberGenerator.GetBytes(32));

        await using var runtime = Runtime();
        var store = new MessagingKeyStore(runtime);
        Assert.Equal(msgKey1, (await store.ReadActiveKeyAsync(Caller(subject, oidc.Issuer), member.TenantId))!.KeyId);

        // 2. Replace Device 1 with Device 2 via real Gateway HTTPS WebAuthn flow -> Messaging Key 1 MUST be atomically revoked!
        var begin2 = await PostOk(client, $"/v1/device-enrollments?tenant_id={member.TenantId:D}", token,
            JsonSerializer.SerializeToUtf8Bytes(new { profile = EnrollmentProfile, expected_identity_version = 2, replace_device_id = device1 }));
        var id2 = begin2.GetProperty("ceremony_id").GetGuid();
        var cand2 = await PostOk(client, $"/v1/device-enrollments/{id2:D}/registration?tenant_id={member.TenantId:D}", token,
            secondWebAuthn.Response(Challenge(begin2), registration: true));
        var curr2 = await PostOk(client, $"/v1/device-enrollments/{id2:D}/candidate-proof?tenant_id={member.TenantId:D}", token,
            secondWebAuthn.Response(Challenge(cand2), registration: false));
        var done2 = await PostOk(client, $"/v1/device-enrollments/{id2:D}/current-proof?tenant_id={member.TenantId:D}", token,
            firstWebAuthn.Response(Challenge(curr2), registration: false));
        var device2 = done2.GetProperty("device_id").GetGuid();

        Assert.Null(await store.ReadActiveKeyAsync(Caller(subject, oidc.Issuer), member.TenantId));
        var revokedKey1 = await store.ReadKeyAsync(Caller(subject, oidc.Issuer), member.TenantId, msgKey1);
        Assert.NotNull(revokedKey1);
        Assert.Equal("revoked", revokedKey1.Status);
        Assert.NotNull(revokedKey1.RevokedAt);

        // 3. Bind Messaging Key 2 to Device 2, then revoke Device 2 -> Messaging Key 2 MUST be atomically revoked!
        var msgKey2 = await SeedKey(member, device2, RandomNumberGenerator.GetBytes(32));
        Assert.Equal(msgKey2, (await store.ReadActiveKeyAsync(Caller(subject, oidc.Issuer), member.TenantId))!.KeyId);

        var rev = await PostOk(client, $"/v1/devices/{device2:D}/revocations?tenant_id={member.TenantId:D}", token,
            JsonSerializer.SerializeToUtf8Bytes(new { profile = EnrollmentProfile, expected_identity_version = 3 }));
        var revId = rev.GetProperty("ceremony_id").GetGuid();
        await PostOk(client, $"/v1/device-revocations/{revId:D}/proof?tenant_id={member.TenantId:D}", token,
            secondWebAuthn.Response(Challenge(rev), registration: false));

        Assert.Null(await store.ReadActiveKeyAsync(Caller(subject, oidc.Issuer), member.TenantId));
        var revokedKey2 = await store.ReadKeyAsync(Caller(subject, oidc.Issuer), member.TenantId, msgKey2);
        Assert.NotNull(revokedKey2);
        Assert.Equal("revoked", revokedKey2.Status);
        Assert.NotNull(revokedKey2.RevokedAt);
    }

    [Fact]
    public async Task ApplicationRolesHaveNoMutationPrivilegesAndRlsIsForced()
    {
        foreach (var role in new[] { "runtime", "provisioner", "enrollment" })
        {
            await using var conn = new NpgsqlConnection(_state.IdentityConnection(role));
            await conn.OpenAsync();
            foreach (var sql in new[]
            {
                "INSERT INTO amdn_identity.identity_key_records DEFAULT VALUES",
                "UPDATE amdn_identity.identity_key_records SET status='revoked'",
                "DELETE FROM amdn_identity.identity_key_records",
                "TRUNCATE amdn_identity.identity_key_records",
                "INSERT INTO amdn_identity.communication_addresses DEFAULT VALUES",
                "UPDATE amdn_identity.communication_addresses SET status='revoked'",
                "DELETE FROM amdn_identity.communication_addresses",
                "TRUNCATE amdn_identity.communication_addresses"
            })
                await Denied(conn, sql, "42501");
            if (role != "runtime")
            {
                await Denied(conn, "SELECT * FROM amdn_identity.identity_key_records", "42501");
                await Denied(conn, "SELECT * FROM amdn_identity.communication_addresses", "42501");
            }
        }

        await using var owner = await Owner();
        Assert.Equal(2L, await Sql(owner, """
            SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname='amdn_identity' AND c.relname IN ('identity_key_records','communication_addresses')
              AND c.relrowsecurity AND c.relforcerowsecurity
            """));
        foreach (var role in new[] { "harness_identity_runtime", "harness_identity_provisioner", "harness_identity_enrollment", "amdn_identity_ceremony_executor" })
        {
            foreach (var fn in new[] { "amdn_identity.preserve_identity_key()", "amdn_identity.revoke_device_messaging_keys()", "amdn_identity.preserve_communication_address()" })
                Assert.Equal(false, await Sql(owner, "SELECT has_function_privilege(@role,@fn,'EXECUTE')", ("role", role), ("fn", fn)));
        }
    }

    [Fact]
    public async Task MissingPartialMismatchedContextAndCancellationDoNotLeakKeysOrAddresses()
    {
        var (person, subject) = await Person();
        var device = await SeedActiveDevice(person);
        await SeedKey(person, device, RandomNumberGenerator.GetBytes(32));
        await SeedAddress(person, $"ctx.{Guid.NewGuid():N}@tenant.example");

        await using var runtime = Runtime();
        int pid;
        await using (var conn = await runtime.OpenConnectionAsync())
        await using (var tx = await conn.BeginTransactionAsync())
        {
            pid = (int)(await Sql(conn, "SELECT pg_backend_pid()"))!;
            await Sql(conn, "SELECT set_config('amdn.tenant_id',@tenant,true)", ("tenant", person.TenantId.ToString("D")));
            Assert.Equal(0L, await Sql(conn, "SELECT count(key_id) FROM amdn_identity.identity_key_records"));
            Assert.Equal(0L, await Sql(conn, "SELECT count(address_id) FROM amdn_identity.communication_addresses"));
            await Sql(conn, """
                SELECT set_config('amdn.tenant_id',@tenant,true),set_config('amdn.user_id',@user,true),
                       set_config('amdn.issuer',@issuer,true),set_config('amdn.subject','wrong-subject',true)
                """, ("tenant", person.TenantId.ToString("D")), ("user", person.UserId.ToString("D")), ("issuer", Issuer));
            Assert.Equal(0L, await Sql(conn, "SELECT count(key_id) FROM amdn_identity.identity_key_records"));
            Assert.Equal(0L, await Sql(conn, "SELECT count(address_id) FROM amdn_identity.communication_addresses"));
            await Sql(conn, "SELECT set_config('amdn.subject',@subject,true)", ("subject", subject));
            Assert.Equal(1L, await Sql(conn, "SELECT count(key_id) FROM amdn_identity.identity_key_records"));
            Assert.Equal(1L, await Sql(conn, "SELECT count(address_id) FROM amdn_identity.communication_addresses"));
            using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            await using var cmd = new NpgsqlCommand("SELECT pg_sleep(10)", conn, tx);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cmd.ExecuteScalarAsync(cancel.Token));
        }

        await using var reused = await runtime.OpenConnectionAsync();
        Assert.Equal(pid, await Sql(reused, "SELECT pg_backend_pid()"));
        Assert.Equal(0L, await Sql(reused, "SELECT count(key_id) FROM amdn_identity.identity_key_records"));
        Assert.Equal(0L, await Sql(reused, "SELECT count(address_id) FROM amdn_identity.communication_addresses"));
    }

    private async Task<(PersonalPostman Person, string Subject)> Person(Guid? tenant = null)
    {
        await using var pool = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"));
        var provisioner = new IdentityProvisioner(pool);
        var subject = "mk-" + Guid.NewGuid().ToString("N");
        var person = await provisioner.EnsureMemberAsync(tenant ?? await provisioner.CreateTenantAsync(), Issuer, subject);
        return (person, subject);
    }

    private async Task<Guid> SeedActiveDevice(PersonalPostman person) => await SeedDevice(person, active: true);

    private async Task<Guid> SeedDevice(PersonalPostman person, bool active)
    {
        await using var owner = await Owner();
        await Sql(owner, """
            INSERT INTO amdn_identity.device_subjects(tenant_id,user_id,rp_id,user_handle)
            VALUES(@tenant,@user,@rp,@handle) ON CONFLICT DO NOTHING
            """, ("tenant", person.TenantId), ("user", person.UserId), ("rp", Rp), ("handle", RandomNumberGenerator.GetBytes(32)));
        var deviceId = (Guid)(await Sql(owner, """
            INSERT INTO amdn_identity.devices(tenant_id,user_id,rp_id,configuration_version,credential_id,public_key_cose,backup_eligible,backup_state,sign_count)
            VALUES(@tenant,@user,@rp,1,@cred,@key,false,false,0) RETURNING device_id
            """, ("tenant", person.TenantId), ("user", person.UserId), ("rp", Rp),
            ("cred", RandomNumberGenerator.GetBytes(32)), ("key", PublicCoseKey())))!;
        if (active)
            await Sql(owner, "UPDATE amdn_identity.devices SET status='credential_active' WHERE device_id=@id", ("id", deviceId));
        return deviceId;
    }

    private async Task<Guid> SeedKey(PersonalPostman person, Guid deviceId, byte[] bytes)
    {
        await using var owner = await Owner();
        return (Guid)(await Sql(owner, """
            INSERT INTO amdn_identity.identity_key_records(tenant_id,user_id,device_id,profile,public_key_bytes)
            VALUES(@tenant,@user,@device,@profile,@bytes) RETURNING key_id
            """, ("tenant", person.TenantId), ("user", person.UserId), ("device", deviceId), ("profile", Profile), ("bytes", bytes)))!;
    }

    private async Task<Guid> SeedAddress(PersonalPostman person, string address)
    {
        await using var owner = await Owner();
        return (Guid)(await Sql(owner, """
            INSERT INTO amdn_identity.communication_addresses(tenant_id,user_id,postman_id,normalized_address)
            VALUES(@tenant,@user,@postman,@address) RETURNING address_id
            """, ("tenant", person.TenantId), ("user", person.UserId), ("postman", person.PostmanId), ("address", address)))!;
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

    private async Task<NpgsqlConnection> Owner()
    {
        var connection = new NpgsqlConnection(_state.IdentityConnection("migrator"));
        await connection.OpenAsync();
        await Sql(connection, "SET ROLE amdn_identity_owner");
        return connection;
    }

    private static async Task<object?> Sql(NpgsqlConnection connection, string sql, params (string Name, object Value)[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value);
        return await command.ExecuteScalarAsync();
    }

    private static async Task Denied(NpgsqlConnection connection, string sql, string state, params (string Name, object Value)[] values)
    {
        var ex = await Assert.ThrowsAsync<PostgresException>(() => Sql(connection, sql, values));
        Assert.Equal(state, ex.SqlState);
    }

    private static async Task<JsonElement> PostOk(HttpClient client, string path, string token, byte[] body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add("Origin", "https://ceremony.invalid");
        request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("N"));
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        return json.RootElement.Clone();
    }

    private static byte[] Challenge(JsonElement value)
    {
        var encoded = value.GetProperty("public_key").GetProperty("challenge").GetString()!;
        return Convert.FromBase64String(encoded.Replace('-', '+').Replace('_', '/') + new string('=', (4 - encoded.Length % 4) % 4));
    }
}
