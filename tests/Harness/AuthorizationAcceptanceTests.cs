using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using AMDN.Enrollment;
using AMDN.Identity.Authentication;
using AMDN.Infrastructure.Identity;
using AMDN.Integration.Tests;
using AMDN.Provisioning;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Xunit;

namespace AMDN.Harness.Tests;

// F1.5 integrated authorization acceptance across real Provisioning, Gateway
// (IdentityApi + EnrollmentApi), runtime metadata stores, PostgreSQL roles and
// size-one pools. All identities, tokens and keys are synthetic.
public sealed class AuthorizationAcceptanceTests
{
    private const string Profile = "amdn-webauthn-enrollment/1";
    private const string Origin = "https://ceremony.invalid";
    private const string Acr = "urn:amdn:test:strong";
    private const string ProvisioningAudience = "amdn-provisioning-api";
    private const string GatewayAudience = "amdn-gateway-api";
    private readonly RunState _state = RunState.Load();

    private sealed record Member(Guid TenantId, Guid UserId, Guid PostmanId, string Subject);

    [Fact]
    public async Task TwoTenantsMultipleUsersIsolateProvisioningOwnerReadsEnrollmentAndMetadata()
    {
        await using var env = await EnvironmentFixture.Start(_state);
        var tenantA = await env.CreateTenant(env.Operator1, "Tenant Alpha");
        var tenantB = await env.CreateTenant(env.Operator1, "Tenant Beta");

        // Two tenants with multiple users, including one external identity enrolled in both.
        var alice = await env.EnrollMember(env.Operator1, tenantA, "alice-" + Key());
        var ann = await env.EnrollMember(env.Operator1, tenantA, "ann-" + Key());
        var bob = await env.EnrollMember(env.Operator1, tenantB, "bob-" + Key());
        var bea = await env.EnrollMember(env.Operator1, tenantB, "bea-" + Key());
        var dualSubject = "dual-" + Key();
        var dualA = await env.EnrollMember(env.Operator1, tenantA, dualSubject);
        var dualB = await env.EnrollMember(env.Operator1, tenantB, dualSubject);

        Assert.NotEqual(dualA.UserId, dualB.UserId);
        Assert.NotEqual(dualA.PostmanId, dualB.PostmanId);
        Assert.NotEqual(alice.UserId, ann.UserId);
        Assert.NotEqual(bob.UserId, bea.UserId);

        foreach (var member in new[] { alice, ann, bob, bea, dualA, dualB })
            await env.GrantDeviceManagement(member);

        // Separate OIDC issuers and audiences across Provisioning and Gateway fail closed.
        await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + tenantA, env.OperatorToken(env.Operator1, "postman.read"), 401);
        await env.ExpectGatewayError("POST", "/v1/device-enrollments?tenant_id=" + tenantA, env.OperatorToken(env.Operator1, "device.manage", stepUp: true), 401, BeginBody(1), withEnrollmentHeaders: true);
        await env.ExpectProvisioningError("POST", "/v1/tenants", env.OwnerToken(alice.Subject, "tenant.provision membership.provision"), 401, "{\"display_name\":\"Forged\"}");
        await env.ExpectProvisioningError("POST", $"/v1/tenants/{tenantA}/memberships", env.OwnerToken(alice.Subject, "membership.provision"), 401,
            JsonSerializer.Serialize(new { issuer = env.OwnerOidc.Issuer, subject = "forged-" + Key() }));

        // Cross-operator isolation: Operator 2 with its own valid grant cannot enroll into Operator 1's tenant.
        await env.ExpectProvisioningError("POST", $"/v1/tenants/{tenantA}/memberships", env.OperatorToken(env.Operator2, "membership.provision"), 404,
            JsonSerializer.Serialize(new { issuer = env.OwnerOidc.Issuer, subject = "intruder-" + Key() }));

        // Scope separation inside Gateway: postman.read cannot manage devices, device.manage cannot read postmen.
        await env.ExpectGatewayError("POST", "/v1/device-enrollments?tenant_id=" + tenantA, env.OwnerToken(alice.Subject, "postman.read", stepUp: true), 403, BeginBody(1), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + tenantA, env.OwnerToken(alice.Subject, "device.manage", stepUp: true), 403);

        // Owner reads across all six memberships with forged tenant headers and provider authority claims.
        foreach (var member in new[] { alice, ann, bob, bea, dualA, dualB })
        {
            var otherTenant = member.TenantId == tenantA ? tenantB : tenantA;
            var token = env.OwnerToken(member.Subject, "postman.read", extra: claims =>
            {
                claims["tenant_id"] = otherTenant.ToString("D");
                claims["user_id"] = bob.UserId.ToString("D");
                claims["role"] = "admin";
            });
            var postman = await env.ReadPostmanOk(member.TenantId, token, forgedTenantHeader: otherTenant);
            Assert.Equal(member.PostmanId, postman.GetProperty("postman_id").GetGuid());
        }

        // Cross-tenant owner reads return 404; missing selection returns 400; store fails closed on ambiguous membership.
        await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + tenantB, env.OwnerToken(alice.Subject, "postman.read"), 404);
        await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + tenantA, env.OwnerToken(bob.Subject, "postman.read"), 404);
        await env.ExpectGatewayError("GET", "/v1/postman", env.OwnerToken(dualSubject, "postman.read"), 400);
        await using var runtimePool = IdentityDatabase.RuntimePool(_state.IdentityConnection("runtime"), 1);
        var postmanStore = new PersonalPostmanStore(runtimePool);
        var deviceStore = new DeviceMetadataStore(runtimePool);
        Assert.Null(await postmanStore.ReadAsync(env.Principal(dualSubject), selectedTenant: null));

        // Enroll devices for Alice, Ann, Bob, Dual(A), Dual(B) through Gateway HTTPS.
        using var aliceKey = new SyntheticWebAuthn();
        using var annKey = new SyntheticWebAuthn();
        using var bobKey = new SyntheticWebAuthn();
        using var dualKeyA = new SyntheticWebAuthn();
        using var dualKeyB = new SyntheticWebAuthn();
        var aliceDevice = await env.EnrollActiveDevice(alice, aliceKey, expectedVersion: 1);
        var annDevice = await env.EnrollActiveDevice(ann, annKey, expectedVersion: 1);
        var bobDevice = await env.EnrollActiveDevice(bob, bobKey, expectedVersion: 1);
        var dualDeviceA = await env.EnrollActiveDevice(dualA, dualKeyA, expectedVersion: 1);
        var dualDeviceB = await env.EnrollActiveDevice(dualB, dualKeyB, expectedVersion: 1);

        // Intra-tenant negative checks (Ann in Tenant A vs Alice in Tenant A).
        await env.ExpectGatewayError("POST", $"/v1/devices/{aliceDevice}/revocations?tenant_id={tenantA}",
            env.OwnerToken(ann.Subject, "device.manage", stepUp: true), 409, RevokeBody(2), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments?tenant_id={tenantA}",
            env.OwnerToken(ann.Subject, "device.manage", stepUp: true), 409, BeginBody(2, aliceDevice), withEnrollmentHeaders: true);
        Assert.Null(await deviceStore.ReadAsync(env.Principal(ann.Subject), tenantA, aliceDevice));

        // Cross-tenant negative checks (Bob in Tenant B vs Alice in Tenant A; Dual in Tenant B vs Dual in Tenant A).
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments?tenant_id={tenantA}",
            env.OwnerToken(bob.Subject, "device.manage", stepUp: true), 404, BeginBody(1), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/devices/{aliceDevice}/revocations?tenant_id={tenantA}",
            env.OwnerToken(bob.Subject, "device.manage", stepUp: true), 404, RevokeBody(2), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/devices/{aliceDevice}/revocations?tenant_id={tenantB}",
            env.OwnerToken(bob.Subject, "device.manage", stepUp: true), 409, RevokeBody(2), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/devices/{dualDeviceA}/revocations?tenant_id={tenantB}",
            env.OwnerToken(dualSubject, "device.manage", stepUp: true), 409, RevokeBody(2), withEnrollmentHeaders: true);
        Assert.Null(await deviceStore.ReadAsync(env.Principal(bob.Subject), tenantA, aliceDevice));
        Assert.Null(await deviceStore.ReadAsync(env.Principal(bob.Subject), tenantB, aliceDevice));
        Assert.Null(await deviceStore.ReadAsync(env.Principal(dualSubject), tenantB, dualDeviceA));

        // In-flight ceremony cannot be driven by a same-tenant peer or foreign-tenant user.
        var aliceRevoke = await env.GatewayOk("POST", $"/v1/devices/{aliceDevice}/revocations?tenant_id={tenantA}",
            env.OwnerToken(alice.Subject, "device.manage", stepUp: true), RevokeBody(2));
        var ceremonyId = aliceRevoke.GetProperty("ceremony_id").GetGuid();
        var forgedProof = annKey.Response(Challenge(aliceRevoke), registration: false);
        await env.ExpectGatewayError("POST", $"/v1/device-revocations/{ceremonyId}/proof?tenant_id={tenantA}",
            env.OwnerToken(ann.Subject, "device.manage", stepUp: true), 404, forgedProof, withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/device-revocations/{ceremonyId}/proof?tenant_id={tenantA}",
            env.OwnerToken(bob.Subject, "device.manage", stepUp: true), 404, forgedProof, withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/device-revocations/{ceremonyId}/proof?tenant_id={tenantB}",
            env.OwnerToken(bob.Subject, "device.manage", stepUp: true), 404, forgedProof, withEnrollmentHeaders: true);

        // Cross-tenant WebAuthn credential/public-key reuse is rejected without exposing or disturbing Tenant A.
        var beaBegin = await env.GatewayOk("POST", $"/v1/device-enrollments?tenant_id={tenantB}",
            env.OwnerToken(bea.Subject, "device.manage", stepUp: true), BeginBody(1));
        var beaCeremony = beaBegin.GetProperty("ceremony_id").GetGuid();
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments/{beaCeremony}/registration?tenant_id={tenantB}",
            env.OwnerToken(bea.Subject, "device.manage", stepUp: true), 409,
            dualKeyA.Response(Challenge(beaBegin), registration: true), withEnrollmentHeaders: true);
        // Same public key with a different credential ID is also rejected on the same ceremony.
        dualKeyA.RotateId();
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments/{beaCeremony}/registration?tenant_id={tenantB}",
            env.OwnerToken(bea.Subject, "device.manage", stepUp: true), 409,
            dualKeyA.Response(Challenge(beaBegin), registration: true), withEnrollmentHeaders: true);

        // Unimplemented endpoints stay 404 even with a valid authenticated owner token.
        var ownerToken = env.OwnerToken(alice.Subject, "postman.read device.manage");
        foreach (var path in new[] { "/v1/messages", "/v1/inbox", "/v1/directory", "/v1/postman/policy", "/v1/postman/audit" })
            await env.ExpectGatewayRawStatus("GET", path, ownerToken, HttpStatusCode.NotFound);

        // Runtime metadata store still sees each user's own active device accurately.
        foreach (var (member, deviceId) in new[] { (alice, aliceDevice), (ann, annDevice), (bob, bobDevice), (dualA, dualDeviceA), (dualB, dualDeviceB) })
        {
            var meta = await deviceStore.ReadAsync(env.Principal(member.Subject), member.TenantId, deviceId);
            Assert.NotNull(meta);
            Assert.Equal("credential_active", meta.Status);
            Assert.NotNull(meta.ActivatedAt);
            Assert.Null(meta.RevokedAt);
        }
    }

    [Fact]
    public async Task DeviceReplacementAndRevocationInvalidateOldCredentialsAndReflectAcrossApis()
    {
        await using var env = await EnvironmentFixture.Start(_state);
        var tenantA = await env.CreateTenant(env.Operator1, "Tenant Alpha");
        var tenantB = await env.CreateTenant(env.Operator1, "Tenant Beta");
        var alice = await env.EnrollMember(env.Operator1, tenantA, "alice-" + Key());
        var ann = await env.EnrollMember(env.Operator1, tenantA, "ann-" + Key());
        var bob = await env.EnrollMember(env.Operator1, tenantB, "bob-" + Key());
        foreach (var member in new[] { alice, ann, bob }) await env.GrantDeviceManagement(member);

        await using var runtimePool = IdentityDatabase.RuntimePool(_state.IdentityConnection("runtime"), 1);
        var postmanStore = new PersonalPostmanStore(runtimePool);
        var deviceStore = new DeviceMetadataStore(runtimePool);

        using var key1 = new SyntheticWebAuthn();
        using var key2 = new SyntheticWebAuthn();
        using var key3 = new SyntheticWebAuthn();
        using var annKey = new SyntheticWebAuthn();
        using var bobKey = new SyntheticWebAuthn();

        var device1 = await env.EnrollActiveDevice(alice, key1, expectedVersion: 1);
        var annDevice = await env.EnrollActiveDevice(ann, annKey, expectedVersion: 1);
        var bobDevice = await env.EnrollActiveDevice(bob, bobKey, expectedVersion: 1);

        Assert.Equal(2L, (await postmanStore.ReadOwnerAsync(env.Principal(alice.Subject, "postman.read"), tenantA))!.IdentityVersion);
        Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(alice.Subject), tenantA, device1))!.Status);

        // Replace Device 1 with Device 2.
        var device2 = await env.ReplaceActiveDevice(alice, device1, key1, key2, expectedVersion: 2);
        Assert.NotEqual(device1, device2);
        Assert.Equal(3L, (await postmanStore.ReadOwnerAsync(env.Principal(alice.Subject, "postman.read"), tenantA))!.IdentityVersion);

        var revokedMeta1 = await deviceStore.ReadAsync(env.Principal(alice.Subject), tenantA, device1);
        var activeMeta2 = await deviceStore.ReadAsync(env.Principal(alice.Subject), tenantA, device2);
        Assert.NotNull(revokedMeta1);
        Assert.Equal("revoked", revokedMeta1.Status);
        Assert.NotNull(revokedMeta1.ActivatedAt);
        Assert.NotNull(revokedMeta1.RevokedAt);
        Assert.NotNull(activeMeta2);
        Assert.Equal("credential_active", activeMeta2.Status);
        Assert.NotNull(activeMeta2.ActivatedAt);
        Assert.Null(activeMeta2.RevokedAt);

        // Replaced Device 1 cannot be revoked again, targeted for replacement, or used to prove Device 2 operations.
        var aliceToken = env.OwnerToken(alice.Subject, "device.manage", stepUp: true);
        await env.ExpectGatewayError("POST", $"/v1/devices/{device1}/revocations?tenant_id={tenantA}", aliceToken, 409, RevokeBody(3), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments?tenant_id={tenantA}", aliceToken, 409, BeginBody(3, device1), withEnrollmentHeaders: true);

        // Begin revocation of Device 2 and try to complete it with old Device 1's key -> rejected; Device 2 stays active.
        var revoke2 = await env.GatewayOk("POST", $"/v1/devices/{device2}/revocations?tenant_id={tenantA}", aliceToken, RevokeBody(3));
        var revoke2Id = revoke2.GetProperty("ceremony_id").GetGuid();
        await env.ExpectGatewayError("POST", $"/v1/device-revocations/{revoke2Id}/proof?tenant_id={tenantA}",
            aliceToken, 400, key1.Response(Challenge(revoke2), registration: false), withEnrollmentHeaders: true);
        Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(alice.Subject), tenantA, device2))!.Status);

        // Complete revocation of Device 2 with Device 2's actual key.
        var revoked2 = await env.GatewayOk("POST", $"/v1/device-revocations/{revoke2Id}/proof?tenant_id={tenantA}",
            aliceToken, key2.Response(Challenge(revoke2), registration: false));
        Assert.Equal(4L, revoked2.GetProperty("committed_identity_version").GetInt64());
        Assert.False(revoked2.GetProperty("messaging_ready").GetBoolean());

        // Both Device 1 and Device 2 are retained as revoked; Device 2 cannot be revoked again or used for replacement.
        Assert.Equal(4L, (await postmanStore.ReadOwnerAsync(env.Principal(alice.Subject, "postman.read"), tenantA))!.IdentityVersion);
        Assert.Equal("revoked", (await deviceStore.ReadAsync(env.Principal(alice.Subject), tenantA, device1))!.Status);
        var revokedMeta2 = await deviceStore.ReadAsync(env.Principal(alice.Subject), tenantA, device2);
        Assert.NotNull(revokedMeta2);
        Assert.Equal("revoked", revokedMeta2.Status);
        Assert.NotNull(revokedMeta2.RevokedAt);
        await env.ExpectGatewayError("POST", $"/v1/devices/{device2}/revocations?tenant_id={tenantA}", aliceToken, 409, RevokeBody(4), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments?tenant_id={tenantA}", aliceToken, 409, BeginBody(4, device2), withEnrollmentHeaders: true);

        // Old revoked credentials cannot be re-enrolled by Alice, while a fresh key completes the open ceremony.
        var reEnroll = await env.GatewayOk("POST", $"/v1/device-enrollments?tenant_id={tenantA}", aliceToken, BeginBody(4));
        var reEnrollId = reEnroll.GetProperty("ceremony_id").GetGuid();
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments/{reEnrollId}/registration?tenant_id={tenantA}",
            aliceToken, 409, key1.Response(Challenge(reEnroll), registration: true), withEnrollmentHeaders: true);
        var reEnrollCandidate = await env.GatewayOk("POST", $"/v1/device-enrollments/{reEnrollId}/registration?tenant_id={tenantA}",
            aliceToken, key3.Response(Challenge(reEnroll), registration: true));
        var reEnrollCompleted = await env.GatewayOk("POST", $"/v1/device-enrollments/{reEnrollId}/candidate-proof?tenant_id={tenantA}",
            aliceToken, key3.Response(Challenge(reEnrollCandidate), registration: false));
        Assert.Equal(5L, reEnrollCompleted.GetProperty("committed_identity_version").GetInt64());
        var device3 = reEnrollCompleted.GetProperty("device_id").GetGuid();
        Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(alice.Subject), tenantA, device3))!.Status);

        // Ann (Tenant A) and Bob (Tenant B) remain unaffected.
        Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(ann.Subject), tenantA, annDevice))!.Status);
        Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(bob.Subject), tenantB, bobDevice))!.Status);
        Assert.Equal(ann.PostmanId, (await env.ReadPostmanOk(tenantA, env.OwnerToken(ann.Subject, "postman.read"))).GetProperty("postman_id").GetGuid());
        Assert.Equal(bob.PostmanId, (await env.ReadPostmanOk(tenantB, env.OwnerToken(bob.Subject, "postman.read"))).GetProperty("postman_id").GetGuid());
    }

    [Theory]
    [InlineData("tenants")]
    [InlineData("users")]
    [InlineData("memberships")]
    [InlineData("postmen")]
    public async Task CurrentMembershipAndLifecycleRevocationDenyAllSurfacesWithoutAffectingOtherTenants(string table)
    {
        await using var env = await EnvironmentFixture.Start(_state);
        var tenantA = await env.CreateTenant(env.Operator1, "Tenant Alpha");
        var tenantB = await env.CreateTenant(env.Operator1, "Tenant Beta");

        var dualSubject = "dual-" + Key();
        var dualA = await env.EnrollMember(env.Operator1, tenantA, dualSubject);
        var dualB = await env.EnrollMember(env.Operator1, tenantB, dualSubject);
        var ann = await env.EnrollMember(env.Operator1, tenantA, "ann-" + Key());
        var bob = await env.EnrollMember(env.Operator1, tenantB, "bob-" + Key());
        foreach (var member in new[] { dualA, dualB, ann, bob }) await env.GrantDeviceManagement(member);

        using var dualKeyA = new SyntheticWebAuthn();
        using var dualKeyB = new SyntheticWebAuthn();
        using var dualCandidate = new SyntheticWebAuthn();
        using var annKey = new SyntheticWebAuthn();
        using var bobKey = new SyntheticWebAuthn();
        var dualDeviceA = await env.EnrollActiveDevice(dualA, dualKeyA, expectedVersion: 1);
        var dualDeviceB = await env.EnrollActiveDevice(dualB, dualKeyB, expectedVersion: 1);
        var annDevice = await env.EnrollActiveDevice(ann, annKey, expectedVersion: 1);
        var bobDevice = await env.EnrollActiveDevice(bob, bobKey, expectedVersion: 1);

        // Mint valid unexpired tokens BEFORE revocation to verify current-state recheck overrides valid tokens.
        var dualReadToken = env.OwnerToken(dualSubject, "postman.read");
        var dualManageToken = env.OwnerToken(dualSubject, "device.manage", stepUp: true);
        var annReadToken = env.OwnerToken(ann.Subject, "postman.read");
        var annManageToken = env.OwnerToken(ann.Subject, "device.manage", stepUp: true);
        var bobReadToken = env.OwnerToken(bob.Subject, "postman.read");

        // Start an in-flight replacement ceremony for Dual in Tenant A before revocation.
        var inFlight = await env.GatewayOk("POST", $"/v1/device-enrollments?tenant_id={tenantA}", dualManageToken, BeginBody(2, dualDeviceA));
        var inFlightId = inFlight.GetProperty("ceremony_id").GetGuid();

        // Revoke the target lifecycle row in Tenant A for Dual (or the entire Tenant A for "tenants").
        await using (var owner = await env.Owner())
        {
            var sql = table switch
            {
                "tenants" => "UPDATE amdn_identity.tenants SET status='revoked' WHERE tenant_id=@tenant",
                "users" => "UPDATE amdn_identity.users SET status='revoked' WHERE tenant_id=@tenant AND user_id=@user",
                "memberships" => "UPDATE amdn_identity.memberships SET status='revoked' WHERE tenant_id=@tenant AND user_id=@user",
                "postmen" => "UPDATE amdn_identity.postmen SET status='revoked' WHERE tenant_id=@tenant AND owner_user_id=@user",
                _ => throw new ArgumentOutOfRangeException(nameof(table))
            };
            await Sql(owner, sql, ("tenant", tenantA), ("user", dualA.UserId));
        }

        // All Tenant A surfaces immediately fail closed for Dual even with previously minted valid tokens.
        // Inactive tenant/user/membership fails context lookup (404); inactive postman fails ceremony authorization (403).
        var enrollmentDenied = table == "postmen" ? 403 : 404;
        await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + tenantA, dualReadToken, 404);
        await env.ExpectGatewayError("POST", "/v1/device-enrollments?tenant_id=" + tenantA, dualManageToken, enrollmentDenied, BeginBody(2), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments/{inFlightId}/registration?tenant_id={tenantA}",
            dualManageToken, enrollmentDenied, dualCandidate.Response(Challenge(inFlight), registration: true), withEnrollmentHeaders: true);
        await env.ExpectGatewayError("POST", $"/v1/devices/{dualDeviceA}/revocations?tenant_id={tenantA}",
            dualManageToken, enrollmentDenied, RevokeBody(2), withEnrollmentHeaders: true);

        await using var runtimePool = IdentityDatabase.RuntimePool(_state.IdentityConnection("runtime"), 1);
        var postmanStore = new PersonalPostmanStore(runtimePool);
        var deviceStore = new DeviceMetadataStore(runtimePool);
        Assert.Null(await postmanStore.ReadOwnerAsync(env.Principal(dualSubject, "postman.read"), tenantA));
        Assert.Null(await deviceStore.ReadAsync(env.Principal(dualSubject), tenantA, dualDeviceA));

        // Direct runtime RLS queries under Tenant A context return zero rows across every readable table.
        await using (var raw = await runtimePool.OpenConnectionAsync())
        await using (var tx = await raw.BeginTransactionAsync())
        {
            await Sql(raw, """
                SELECT set_config('amdn.tenant_id',@tenant,true),set_config('amdn.user_id',@user,true),
                       set_config('amdn.issuer',@issuer,true),set_config('amdn.subject',@subject,true)
                """, ("tenant", tenantA.ToString("D")), ("user", dualA.UserId.ToString("D")),
                ("issuer", env.OwnerOidc.Issuer), ("subject", dualSubject));
            foreach (var query in new[]
            {
                "SELECT count(*) FROM amdn_identity.postmen",
                "SELECT count(*) FROM amdn_identity.owner_grants",
                "SELECT count(device_id) FROM amdn_identity.devices"
            })
                Assert.Equal(0L, await Sql(raw, query));
            if (table != "postmen")
            {
                foreach (var query in new[]
                {
                    "SELECT count(*) FROM amdn_identity.tenants",
                    "SELECT count(*) FROM amdn_identity.users",
                    "SELECT count(*) FROM amdn_identity.memberships"
                })
                    Assert.Equal(0L, await Sql(raw, query));
            }
        }

        // Blast-radius check: Dual in Tenant B and Bob in Tenant B remain completely functional.
        Assert.Equal(dualB.PostmanId, (await env.ReadPostmanOk(tenantB, dualReadToken)).GetProperty("postman_id").GetGuid());
        Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(dualSubject), tenantB, dualDeviceB))!.Status);
        var revokeDualB = await env.GatewayOk("POST", $"/v1/devices/{dualDeviceB}/revocations?tenant_id={tenantB}", dualManageToken, RevokeBody(2));
        Assert.Equal("awaiting_revocation_proof", revokeDualB.GetProperty("state").GetString());
        Assert.Equal(bob.PostmanId, (await env.ReadPostmanOk(tenantB, bobReadToken)).GetProperty("postman_id").GetGuid());
        Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(bob.Subject), tenantB, bobDevice))!.Status);

        // Same-tenant peer Ann is denied only when Tenant A itself is revoked; otherwise Ann stays unaffected.
        if (table == "tenants")
        {
            await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + tenantA, annReadToken, 404);
            await env.ExpectGatewayError("POST", $"/v1/devices/{annDevice}/revocations?tenant_id={tenantA}", annManageToken, 404, RevokeBody(2), withEnrollmentHeaders: true);
            Assert.Null(await deviceStore.ReadAsync(env.Principal(ann.Subject), tenantA, annDevice));
        }
        else
        {
            Assert.Equal(ann.PostmanId, (await env.ReadPostmanOk(tenantA, annReadToken)).GetProperty("postman_id").GetGuid());
            Assert.Equal("credential_active", (await deviceStore.ReadAsync(env.Principal(ann.Subject), tenantA, annDevice))!.Status);
            var revokeAnn = await env.GatewayOk("POST", $"/v1/devices/{annDevice}/revocations?tenant_id={tenantA}", annManageToken, RevokeBody(2));
            Assert.Equal("awaiting_revocation_proof", revokeAnn.GetProperty("state").GetString());
        }
    }

    [Fact]
    public async Task GrantRevocationsAreSurfaceAndTenantScoped()
    {
        await using var env = await EnvironmentFixture.Start(_state);
        var tenantA = await env.CreateTenant(env.Operator1, "Tenant Alpha");
        var tenantB = await env.CreateTenant(env.Operator1, "Tenant Beta");
        var dualSubject = "dual-" + Key();
        var dualA = await env.EnrollMember(env.Operator1, tenantA, dualSubject);
        var dualB = await env.EnrollMember(env.Operator1, tenantB, dualSubject);
        await env.GrantDeviceManagement(dualA);
        await env.GrantDeviceManagement(dualB);

        var readToken = env.OwnerToken(dualSubject, "postman.read");
        var manageToken = env.OwnerToken(dualSubject, "device.manage", stepUp: true);
        var operatorToken = env.OperatorToken(env.Operator1, "tenant.provision");
        using (var allowed = await env.SendProvisioning("POST", "/v1/tenants", operatorToken, "{\"display_name\":\"Before revocation\"}"))
            Assert.Equal(HttpStatusCode.Created, allowed.StatusCode);

        // Revoking device.manage grant in Tenant A denies Tenant A enrollment (403) without breaking Tenant A postman.read or Tenant B enrollment.
        await using (var owner = await env.Owner())
        {
            var revoked = await Sql(owner,
                "SELECT amdn_identity.administer_device_grant(@command,@tenant,@user,@postman,'grant.revoke',1,NULL,'f15-revoke-device-grant')",
                ("command", Guid.NewGuid()), ("tenant", dualA.TenantId), ("user", dualA.UserId), ("postman", dualA.PostmanId));
            Assert.Equal("ok", JsonSerializer.Deserialize<JsonElement>((string)revoked!).GetProperty("outcome").GetString());
        }
        await env.ExpectGatewayError("POST", $"/v1/device-enrollments?tenant_id={tenantA}", manageToken, 403, BeginBody(1), withEnrollmentHeaders: true);
        Assert.Equal(dualA.PostmanId, (await env.ReadPostmanOk(tenantA, readToken)).GetProperty("postman_id").GetGuid());
        Assert.Equal("awaiting_registration", (await env.GatewayOk("POST", $"/v1/device-enrollments?tenant_id={tenantB}", manageToken, BeginBody(1))).GetProperty("state").GetString());

        // Revoking postman.read owner_grant in Tenant B denies Tenant B read (404) without breaking Tenant A read.
        await using (var owner = await env.Owner())
            await Sql(owner, "UPDATE amdn_identity.owner_grants SET status='revoked' WHERE tenant_id=@tenant AND postman_id=@postman",
                ("tenant", dualB.TenantId), ("postman", dualB.PostmanId));
        await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + tenantB, readToken, 404);
        Assert.Equal(dualA.PostmanId, (await env.ReadPostmanOk(tenantA, readToken)).GetProperty("postman_id").GetGuid());

        // Revoking Operator 1's platform grant denies Operator 1 provisioning without affecting Operator 2 or existing owners.
        await using (var owner = await env.Owner())
            await Sql(owner, "UPDATE amdn_identity.platform_grants SET status='revoked' WHERE issuer=@issuer AND subject=@subject",
                ("issuer", env.OperatorOidc.Issuer), ("subject", env.Operator1));
        await env.ExpectProvisioningError("POST", "/v1/tenants", operatorToken, 403, "{\"display_name\":\"Denied\"}");
        var tenantC = await env.CreateTenant(env.Operator2, "Tenant Gamma");
        Assert.NotEqual(Guid.Empty, tenantC);
        Assert.Equal(dualA.PostmanId, (await env.ReadPostmanOk(tenantA, readToken)).GetProperty("postman_id").GetGuid());
    }

    [Fact]
    public async Task ConcurrentSizeOnePoolsReusePhysicalConnectionsWithoutCrossTenantLeakage()
    {
        await using var runtimePool = IdentityDatabase.RuntimePool(_state.IdentityConnection("runtime"), maximumPoolSize: 1);
        await using var provisioningPool = IdentityDatabase.ProvisioningPool(_state.IdentityConnection("provisioner"), maximumPoolSize: 1);
        await using var enrollmentPool = EnrollmentDatabase.Pool(_state.IdentityConnection("enrollment"), maximumPoolSize: 1);

        var runtimePid = await CleanRuntimePid(runtimePool);
        var enrollmentPid = await CleanEnrollmentPid(enrollmentPool);
        var provisioningPid = await BackendPid(provisioningPool);

        await using var env = await EnvironmentFixture.Start(_state, runtimePoolOverride: runtimePool, provisioningPoolOverride: provisioningPool, enrollmentPoolSize: 1);

        var tenantA = await env.CreateTenant(env.Operator1, "Tenant Alpha");
        var tenantB = await env.CreateTenant(env.Operator1, "Tenant Beta");
        var alice = await env.EnrollMember(env.Operator1, tenantA, "alice-" + Key());
        var ann = await env.EnrollMember(env.Operator1, tenantA, "ann-" + Key());
        var bob = await env.EnrollMember(env.Operator1, tenantB, "bob-" + Key());
        var bea = await env.EnrollMember(env.Operator1, tenantB, "bea-" + Key());
        foreach (var member in new[] { alice, ann, bob, bea }) await env.GrantDeviceManagement(member);

        // Concurrent provisioning across two operators on the size-one provisioning pool.
        var provisioningResults = await Task.WhenAll(
            env.SendProvisioning("POST", $"/v1/tenants/{tenantA}/memberships", env.OperatorToken(env.Operator2, "membership.provision"),
                JsonSerializer.Serialize(new { issuer = env.OwnerOidc.Issuer, subject = "op2-denied-" + Key() })),
            env.SendProvisioning("POST", "/v1/tenants", env.OperatorToken(env.Operator2, "tenant.provision"), "{\"display_name\":\"Op2\"}"),
            env.SendProvisioning("POST", $"/v1/tenants/{tenantB}/memberships", env.OperatorToken(env.Operator1, "membership.provision"),
                JsonSerializer.Serialize(new { issuer = env.OwnerOidc.Issuer, subject = "op1-extra-" + Key() })));
        try
        {
            Assert.Equal(HttpStatusCode.NotFound, provisioningResults[0].StatusCode);
            Assert.Equal(HttpStatusCode.Created, provisioningResults[1].StatusCode);
            Assert.Equal(HttpStatusCode.Created, provisioningResults[2].StatusCode);
        }
        finally
        {
            foreach (var result in provisioningResults) result.Dispose();
        }
        Assert.Equal(provisioningPid, await BackendPid(provisioningPool));

        // Enroll devices for all four users, then interleave concurrent owner reads, metadata reads,
        // enrollment calls, and cross-tenant denials across size-one pools.
        using var k1 = new SyntheticWebAuthn();
        using var k2 = new SyntheticWebAuthn();
        using var k3 = new SyntheticWebAuthn();
        using var k4 = new SyntheticWebAuthn();
        var members = new[]
        {
            (Member: alice, Device: await env.EnrollActiveDevice(alice, k1, 1)),
            (Member: ann, Device: await env.EnrollActiveDevice(ann, k2, 1)),
            (Member: bob, Device: await env.EnrollActiveDevice(bob, k3, 1)),
            (Member: bea, Device: await env.EnrollActiveDevice(bea, k4, 1))
        };

        var deviceStore = new DeviceMetadataStore(runtimePool);
        var tasks = new List<Task>();
        for (var round = 0; round < 3; round++)
        {
            foreach (var entry in members)
            {
                var otherTenant = entry.Member.TenantId == tenantA ? tenantB : tenantA;
                tasks.Add(Task.Run(async () =>
                {
                    var ok = await env.ReadPostmanOk(entry.Member.TenantId, env.OwnerToken(entry.Member.Subject, "postman.read"));
                    Assert.Equal(entry.Member.PostmanId, ok.GetProperty("postman_id").GetGuid());
                }));
                tasks.Add(Task.Run(async () =>
                    await env.ExpectGatewayError("GET", "/v1/postman?tenant_id=" + otherTenant, env.OwnerToken(entry.Member.Subject, "postman.read"), 404)));
                tasks.Add(Task.Run(async () =>
                {
                    var meta = await deviceStore.ReadAsync(env.Principal(entry.Member.Subject), entry.Member.TenantId, entry.Device);
                    Assert.NotNull(meta);
                    Assert.Equal(entry.Member.UserId, meta.UserId);
                    Assert.Equal("credential_active", meta.Status);
                }));
                tasks.Add(Task.Run(async () =>
                    Assert.Null(await deviceStore.ReadAsync(env.Principal(entry.Member.Subject), otherTenant, entry.Device))));
                tasks.Add(Task.Run(async () =>
                    await env.ExpectGatewayError("POST", $"/v1/device-enrollments?tenant_id={otherTenant}",
                        env.OwnerToken(entry.Member.Subject, "device.manage", stepUp: true), 404, BeginBody(1), withEnrollmentHeaders: true)));
                tasks.Add(Task.Run(async () =>
                    await env.ExpectGatewayError("POST", $"/v1/device-enrollments?tenant_id={entry.Member.TenantId:D}",
                        env.OwnerToken(entry.Member.Subject, "device.manage", stepUp: true), 409, BeginBody(1), withEnrollmentHeaders: true)));
            }
        }
        await Task.WhenAll(tasks);

        // Confirm the size-one runtime pool reused the exact same physical backend with zero residual RLS context.
        Assert.Equal(runtimePid, await CleanRuntimePid(runtimePool));
        Assert.Equal(enrollmentPid, await CleanEnrollmentPid(enrollmentPool));

        // Direct enrollment commands on a size-one pool reuse the same backend across Alice and Bob with no context leak.
        var commands = new EnrollmentCommands(enrollmentPool);
        await Task.WhenAll(members.Select(entry => Task.Run(async () =>
        {
            var otherTenant = entry.Member.TenantId == tenantA ? tenantB : tenantA;
            var ok = await commands.AuthorizeAsync(env.EnrollmentPrincipal(entry.Member, entry.Member.TenantId));
            Assert.Equal("ok", ok.GetProperty("outcome").GetString());
            var denied = await commands.AuthorizeAsync(env.EnrollmentPrincipal(entry.Member, otherTenant));
            Assert.Equal("not_found", denied.GetProperty("outcome").GetString());
        })));
        Assert.Equal(enrollmentPid, await CleanEnrollmentPid(enrollmentPool));
    }

    [Fact]
    public async Task RoleSeparationAndPoolGuardsPreventCrossBoundaryEscalationAcrossAllLogins()
    {
        // Every guarded pool constructor rejects every foreign login.
        foreach (var wrong in new[] { "provisioner", "enrollment", "migrator", "messaging", "delivery" })
        {
            await using var pool = IdentityDatabase.RuntimePool(_state.IdentityConnection(wrong), 1);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await pool.OpenConnectionAsync(); });
        }
        foreach (var wrong in new[] { "runtime", "enrollment", "migrator", "messaging", "delivery" })
        {
            await using var pool = IdentityDatabase.ProvisioningPool(_state.IdentityConnection(wrong), 1);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await pool.OpenConnectionAsync(); });
        }
        foreach (var wrong in new[] { "runtime", "provisioner", "migrator", "dual", "messaging", "delivery" })
        {
            await using var pool = EnrollmentDatabase.Pool(_state.IdentityConnection(wrong), 1);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await pool.OpenConnectionAsync(); });
        }

        // Verify all logins and group roles lack superuser/BYPASSRLS/CREATEROLE/CREATEDB/REPLICATION,
        // and all 19 data tables in amdn_identity have ENABLE + FORCE ROW LEVEL SECURITY.
        await using (var migrator = new NpgsqlConnection(_state.IdentityConnection("migrator")))
        {
            await migrator.OpenAsync();
            await Sql(migrator, "SET ROLE amdn_identity_owner");
            Assert.Equal(0L, await Sql(migrator, """
                SELECT count(*) FROM pg_roles
                WHERE rolname IN ('harness_identity_runtime','harness_identity_provisioner','harness_identity_enrollment','harness_identity_migrator','harness_identity_dual','harness_messaging_app','harness_delivery_worker',
                  'amdn_identity_owner','amdn_identity_runtime','amdn_identity_provisioner','amdn_identity_enrollment','amdn_identity_ceremony_executor','amdn_messaging_app','amdn_messaging_executor','amdn_delivery_worker','amdn_delivery_executor')
                  AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
                """));
            Assert.Equal(19L, await Sql(migrator, """
                SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='amdn_identity' AND c.relkind='r' AND c.relname<>'schema_migrations'
                  AND c.relrowsecurity AND c.relforcerowsecurity
                """));
            Assert.Equal(0L, await Sql(migrator, """
                SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='amdn_identity' AND c.relkind='r' AND c.relname<>'schema_migrations'
                  AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
                """));
        }

        // Cross-boundary privilege denials for all five application logins.
        var allGroupRoles = new[] { "amdn_identity_owner", "amdn_identity_runtime", "amdn_identity_provisioner", "amdn_identity_enrollment", "amdn_identity_ceremony_executor", "amdn_messaging_app", "amdn_messaging_executor", "amdn_delivery_worker", "amdn_delivery_executor" };
        foreach (var login in new[] { "runtime", "provisioner", "enrollment", "messaging", "delivery" })
        {
            await using var conn = new NpgsqlConnection(_state.IdentityConnection(login));
            await conn.OpenAsync();
            foreach (var role in allGroupRoles)
                await AssertInsufficientPrivilege(conn, "SET ROLE " + role);
            await AssertInsufficientPrivilege(conn, "SELECT * FROM amdn_identity.schema_migrations");
        }

        await using (var runtime = new NpgsqlConnection(_state.IdentityConnection("runtime")))
        {
            await runtime.OpenAsync();
            foreach (var sql in new[]
            {
                "SELECT * FROM amdn_identity.platform_grants",
                "SELECT * FROM amdn_identity.provisioning_audit",
                "SELECT * FROM amdn_identity.device_subjects",
                "SELECT * FROM amdn_identity.device_management_grants",
                "SELECT * FROM amdn_identity.device_ceremonies",
                "SELECT * FROM amdn_identity.device_administration_audit",
                "SELECT credential_id, public_key_cose FROM amdn_identity.devices",
                "SELECT amdn_enrollment.authorize(NULL)"
            })
                await AssertInsufficientPrivilege(runtime, sql);
        }

        await using (var provisioner = new NpgsqlConnection(_state.IdentityConnection("provisioner")))
        {
            await provisioner.OpenAsync();
            foreach (var sql in new[]
            {
                "SELECT * FROM amdn_identity.devices",
                "SELECT * FROM amdn_identity.device_subjects",
                "SELECT * FROM amdn_identity.device_management_grants",
                "SELECT * FROM amdn_identity.device_ceremonies",
                "SELECT * FROM amdn_identity.device_administration_audit",
                "INSERT INTO amdn_identity.platform_grants(issuer,subject,expires_at,tenant_limit) VALUES('https://x.invalid','x',clock_timestamp()+interval '1 hour',1)",
                "DELETE FROM amdn_identity.provisioning_audit",
                "DELETE FROM amdn_identity.provisioning_commands",
                "SELECT amdn_enrollment.authorize(NULL)"
            })
                await AssertInsufficientPrivilege(provisioner, sql);
        }

        await using (var enrollment = new NpgsqlConnection(_state.IdentityConnection("enrollment")))
        {
            await enrollment.OpenAsync();
            foreach (var sql in new[]
            {
                "SELECT * FROM amdn_identity.tenants",
                "SELECT * FROM amdn_identity.postmen",
                "SELECT * FROM amdn_identity.owner_grants",
                "SELECT * FROM amdn_identity.devices",
                "SELECT * FROM amdn_identity.device_ceremonies",
                "SELECT * FROM amdn_identity.resolve_membership('https://x.invalid','x',NULL)",
                "SELECT amdn_identity.lock_owner_grant(gen_random_uuid(),gen_random_uuid(),gen_random_uuid())",
                "SELECT amdn_identity.enrollment_context(NULL)"
            })
                await AssertInsufficientPrivilege(enrollment, sql);
        }
    }

    [Theory]
    [InlineData("runtime")]
    [InlineData("provisioner")]
    public async Task IdentityPoolsRejectCombinedRuntimeAndProvisionerMembership(string role)
    {
        await using var login = new NpgsqlConnection(_state.IdentityConnection("dual"));
        await login.OpenAsync();
        foreach (var required in new[] { "amdn_identity_runtime", "amdn_identity_provisioner" })
            Assert.Equal(true, await Sql(login, "SELECT pg_has_role(current_user,@role,'USAGE')", ("role", required)));
        foreach (var forbidden in new[] { "amdn_identity_owner", "amdn_identity_enrollment", "amdn_identity_ceremony_executor" })
            Assert.Equal(false, await Sql(login, "SELECT pg_has_role(current_user,@role,'MEMBER')", ("role", forbidden)));
        Assert.Equal(false, await Sql(login, "SELECT rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication FROM pg_roles WHERE rolname=current_user"));
        Assert.Equal(0L, await Sql(login, """
            SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname IN ('amdn_identity','amdn_enrollment') AND c.relowner=current_user::regrole
            """));

        await using var pool = role == "runtime"
            ? IdentityDatabase.RuntimePool(_state.IdentityConnection("dual"), 1)
            : IdentityDatabase.ProvisioningPool(_state.IdentityConnection("dual"), 1);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await pool.OpenConnectionAsync(); });
    }

    [Theory]
    [InlineData("runtime", "amdn_identity")]
    [InlineData("provisioner", "amdn_identity")]
    [InlineData("runtime", "amdn_enrollment")]
    [InlineData("provisioner", "amdn_enrollment")]
    [InlineData("runtime", "amdn_messaging")]
    [InlineData("provisioner", "amdn_messaging")]
    [InlineData("runtime", "amdn_delivery")]
    [InlineData("provisioner", "amdn_delivery")]
    public async Task IdentityPoolsRejectOtherwiseValidLoginOwningProtectedTable(string role, string schema)
    {
        NpgsqlDataSource Pool() => role == "runtime"
            ? IdentityDatabase.RuntimePool(_state.IdentityConnection(role), 1)
            : IdentityDatabase.ProvisioningPool(_state.IdentityConnection(role), 1);

        await using (var healthy = Pool())
        await using (var connection = await healthy.OpenConnectionAsync())
            Assert.Equal("harness_identity_" + role, await Sql(connection, "SELECT current_user"));

        await using var owner = new NpgsqlConnection(_state.IdentityConnection("migrator"));
        await owner.OpenAsync();
        await Sql(owner, "SET ROLE amdn_identity_owner");
        await using var login = new NpgsqlConnection(_state.IdentityConnection(role));
        await login.OpenAsync();
        var name = "pool_guard_" + Key();
        var table = schema + "." + name;
        var extraUsage = schema is "amdn_messaging" or "amdn_delivery";
        try
        {
            await Sql(owner, extraUsage
                ? $"GRANT USAGE, CREATE ON SCHEMA {schema} TO harness_identity_{role}"
                : $"GRANT CREATE ON SCHEMA {schema} TO harness_identity_{role}");
            await Sql(login, $"CREATE TABLE {table}(id integer)");
            await Sql(owner, extraUsage
                ? $"REVOKE USAGE, CREATE ON SCHEMA {schema} FROM harness_identity_{role}"
                : $"REVOKE CREATE ON SCHEMA {schema} FROM harness_identity_{role}");
            Assert.Equal(false, await Sql(login, "SELECT has_schema_privilege(current_user,@schema,'CREATE')", ("schema", schema)));
            Assert.Equal(true, await Sql(login, """
                SELECT c.relowner=current_user::regrole FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname=@schema AND c.relname=@table
                """, ("schema", schema), ("table", name)));
            await using var rejected = Pool();
            await Assert.ThrowsAsync<InvalidOperationException>(async () => { await using var _ = await rejected.OpenConnectionAsync(); });
        }
        finally
        {
            await Sql(owner, extraUsage
                ? $"REVOKE USAGE, CREATE ON SCHEMA {schema} FROM harness_identity_{role}"
                : $"REVOKE CREATE ON SCHEMA {schema} FROM harness_identity_{role}");
            await Sql(owner, $"DROP TABLE IF EXISTS {table}");
        }

        await using var restored = Pool();
        await using var restoredConnection = await restored.OpenConnectionAsync();
        Assert.Equal("harness_identity_" + role, await Sql(restoredConnection, "SELECT current_user"));
    }

    private static async Task AssertInsufficientPrivilege(NpgsqlConnection connection, string sql)
    {
        var exception = await Assert.ThrowsAsync<PostgresException>(() => Sql(connection, sql));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, exception.SqlState);
    }

    private static async Task<int> BackendPid(NpgsqlDataSource pool)
    {
        await using var connection = await pool.OpenConnectionAsync();
        return (int)(await Sql(connection, "SELECT pg_backend_pid()"))!;
    }

    private static async Task<int> CleanRuntimePid(NpgsqlDataSource pool)
    {
        await using var connection = await pool.OpenConnectionAsync();
        Assert.Equal(0L, await Sql(connection, "SELECT count(*) FROM amdn_identity.postmen"));
        Assert.Equal(0L, await Sql(connection, "SELECT count(device_id) FROM amdn_identity.devices"));
        foreach (var setting in new[] { "amdn.tenant_id", "amdn.user_id", "amdn.issuer", "amdn.subject" })
            Assert.Equal(DBNull.Value, await Sql(connection, "SELECT nullif(current_setting(@setting,true),'')", ("setting", setting)));
        return (int)(await Sql(connection, "SELECT pg_backend_pid()"))!;
    }

    private static async Task<int> CleanEnrollmentPid(NpgsqlDataSource pool)
    {
        await using var connection = await pool.OpenConnectionAsync();
        Assert.Equal("harness_identity_enrollment", await Sql(connection, "SELECT current_user"));
        foreach (var setting in new[] { "amdn.tenant_id", "amdn.user_id", "amdn.issuer", "amdn.subject", "amdn.configuration_id" })
            Assert.Equal(DBNull.Value, await Sql(connection, "SELECT nullif(current_setting(@setting,true),'')", ("setting", setting)));
        return (int)(await Sql(connection, "SELECT pg_backend_pid()"))!;
    }

    private static async Task<object?> Sql(NpgsqlConnection connection, string text, params (string Name, object Value)[] values)
    {
        await using var command = new NpgsqlCommand(text, connection);
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value);
        return await command.ExecuteScalarAsync();
    }

    private static byte[] BeginBody(long version, Guid? replace = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new { profile = Profile, expected_identity_version = version, replace_device_id = replace });

    private static byte[] RevokeBody(long version) =>
        JsonSerializer.SerializeToUtf8Bytes(new { profile = Profile, expected_identity_version = version });

    private static string Key() => Guid.NewGuid().ToString("N");

    private static byte[] Challenge(JsonElement value)
    {
        var encoded = value.GetProperty("public_key").GetProperty("challenge").GetString()!;
        return Convert.FromBase64String(encoded.Replace('-', '+').Replace('_', '/') + new string('=', (4 - encoded.Length % 4) % 4));
    }

    private sealed class EnvironmentFixture : IAsyncDisposable
    {
        private readonly RunState _state;
        public OidcFixture OperatorOidc { get; } = new();
        public OidcFixture OwnerOidc { get; } = new();
        public string Operator1 { get; } = "operator1-" + Key();
        public string Operator2 { get; } = "operator2-" + Key();
        public Guid ConfigurationId { get; } = Guid.NewGuid();
        private WebApplicationFactory<ProvisioningProgram> _provisioningApp = null!;
        private WebApplicationFactory<Program> _gatewayApp = null!;
        private HttpClient _provisioning = null!;
        private HttpClient _gateway = null!;

        private EnvironmentFixture(RunState state) => _state = state;

        public static async Task<EnvironmentFixture> Start(RunState state, NpgsqlDataSource? runtimePoolOverride = null,
            NpgsqlDataSource? provisioningPoolOverride = null, int enrollmentPoolSize = 2)
        {
            var env = new EnvironmentFixture(state);
            await env.OperatorOidc.InitializeAsync();
            await env.OwnerOidc.InitializeAsync();

            await using (var owner = await env.Owner())
            {
                foreach (var subject in new[] { env.Operator1, env.Operator2 })
                    await Sql(owner, """
                        INSERT INTO amdn_identity.platform_grants(issuer,subject,expires_at,tenant_limit)
                          VALUES(@issuer,@subject,clock_timestamp()+interval '1 hour',16)
                        """, ("issuer", env.OperatorOidc.Issuer), ("subject", subject));
                var configured = await Sql(owner,
                    "SELECT amdn_identity.administer_device_configuration(@command,@config,0,'ceremony.invalid',@origin,ARRAY['urn:amdn:test:strong'],900,true,'f15-fixture')",
                    ("command", Guid.NewGuid()), ("config", env.ConfigurationId), ("origin", Origin));
                Assert.Equal("ok", JsonSerializer.Deserialize<JsonElement>((string)configured!).GetProperty("outcome").GetString());
            }

            env._provisioningApp = env.OperatorOidc.Application<ProvisioningProgram>(new Dictionary<string, string?>
            {
                ["Authentication:Oidc:Audience"] = ProvisioningAudience,
                ["ProvisioningApi:Enabled"] = "true",
                ["ProvisioningApi:ConnectionString"] = state.IdentityConnection("provisioner"),
                ["ProvisioningApi:RequestsPerMinute"] = "1000",
                ["ProvisioningApi:ActorRequestsPerMinute"] = "1000",
                ["ProvisioningApi:TenantMemberLimit"] = "16",
                ["ProvisioningApi:OwnerIssuer"] = env.OwnerOidc.Issuer
            }, configure: provisioningPoolOverride is null ? null : services =>
            {
                ReplaceSingleton(services, provisioningPoolOverride);
            });

            env._gatewayApp = env.OwnerOidc.Application<Program>(new Dictionary<string, string?>
            {
                ["Authentication:Oidc:Audience"] = GatewayAudience,
                ["Authentication:DeviceStepUp:Enabled"] = "true",
                ["Authentication:DeviceStepUp:AllowedAcrValues:0"] = Acr,
                ["Authentication:DeviceStepUp:MaximumAgeSeconds"] = "120",
                ["IdentityApi:Enabled"] = "true",
                ["IdentityApi:ConnectionString"] = state.IdentityConnection("runtime"),
                ["IdentityApi:RequestsPerMinute"] = "1000",
                ["IdentityApi:ActorRequestsPerMinute"] = "1000",
                ["IdentityApi:TenantRequestsPerMinute"] = "1000",
                ["EnrollmentApi:Enabled"] = "true",
                ["EnrollmentApi:ConnectionString"] = state.IdentityConnection("enrollment"),
                ["EnrollmentApi:ConfigurationId"] = env.ConfigurationId.ToString("D"),
                ["EnrollmentApi:Origin"] = Origin,
                ["EnrollmentApi:MaximumPoolSize"] = enrollmentPoolSize.ToString(),
                ["EnrollmentApi:RequestsPerMinute"] = "1000",
                ["EnrollmentApi:ActorRequestsPerMinute"] = "1000",
                ["EnrollmentApi:TenantRequestsPerMinute"] = "1000",
                ["EnrollmentApi:MaximumConcurrentProofs"] = "4"
            }, configure: runtimePoolOverride is null ? null : services =>
            {
                ReplaceSingleton(services, runtimePoolOverride);
            });

            env._provisioning = env.OperatorOidc.Client(env._provisioningApp);
            env._gateway = env.OwnerOidc.Client(env._gatewayApp);
            return env;
        }

        private static void ReplaceSingleton(IServiceCollection services, NpgsqlDataSource pool)
        {
            for (var i = services.Count - 1; i >= 0; i--)
                if (services[i].ServiceType == typeof(NpgsqlDataSource)) services.RemoveAt(i);
            services.AddSingleton(pool);
        }

        public async Task<NpgsqlConnection> Owner()
        {
            var connection = new NpgsqlConnection(_state.IdentityConnection("migrator"));
            await connection.OpenAsync();
            await Sql(connection, "SET ROLE amdn_identity_owner");
            return connection;
        }

        public string OperatorToken(string subject, string scope, bool stepUp = false) => OperatorOidc.Token(claims =>
        {
            claims["aud"] = ProvisioningAudience;
            claims["sub"] = subject;
            claims["scope"] = scope;
            if (stepUp)
            {
                claims["acr"] = Acr;
                claims["auth_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1;
            }
        });

        public string OwnerToken(string subject, string scope, bool stepUp = false, Action<Dictionary<string, object>>? extra = null) => OwnerOidc.Token(claims =>
        {
            claims["aud"] = GatewayAudience;
            claims["sub"] = subject;
            claims["scope"] = scope;
            if (stepUp)
            {
                claims["acr"] = Acr;
                claims["auth_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1;
            }
            extra?.Invoke(claims);
        });

        public ClaimsPrincipal Principal(string subject, string? scope = null)
        {
            var claims = new List<Claim> { new("iss", OwnerOidc.Issuer), new("sub", subject) };
            if (scope is not null) claims.Add(new Claim("scope", scope));
            return new ClaimsPrincipal(new ClaimsIdentity(claims, IdentityAuthentication.Scheme));
        }

        public EnrollmentPrincipal EnrollmentPrincipal(Member member, Guid selectedTenant)
        {
            var now = DateTime.UtcNow;
            return new EnrollmentPrincipal(new CeremonyActor(selectedTenant, OwnerOidc.Issuer, member.Subject,
                "synthetic-client", Origin, ConfigurationId, "device.manage", Acr, now.AddSeconds(-1), now.AddMinutes(2)));
        }

        public async Task<Guid> CreateTenant(string operatorSubject, string displayName)
        {
            using var response = await SendProvisioning("POST", "/v1/tenants", OperatorToken(operatorSubject, "tenant.provision"),
                JsonSerializer.Serialize(new { display_name = displayName }));
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            return json.RootElement.GetProperty("tenant_id").GetGuid();
        }

        public async Task<Member> EnrollMember(string operatorSubject, Guid tenantId, string subject)
        {
            using var response = await SendProvisioning("POST", $"/v1/tenants/{tenantId:D}/memberships",
                OperatorToken(operatorSubject, "membership.provision"),
                JsonSerializer.Serialize(new { issuer = OwnerOidc.Issuer, subject }));
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            var root = json.RootElement;
            return new(root.GetProperty("tenant_id").GetGuid(), root.GetProperty("user_id").GetGuid(),
                root.GetProperty("postman_id").GetGuid(), subject);
        }

        public async Task GrantDeviceManagement(Member member)
        {
            await using var owner = await Owner();
            var granted = await Sql(owner,
                "SELECT amdn_identity.administer_device_grant(@command,@tenant,@user,@postman,'grant.issue',0,clock_timestamp()+interval '1 hour','f15-fixture')",
                ("command", Guid.NewGuid()), ("tenant", member.TenantId), ("user", member.UserId), ("postman", member.PostmanId));
            Assert.Equal("ok", JsonSerializer.Deserialize<JsonElement>((string)granted!).GetProperty("outcome").GetString());
        }

        public async Task<Guid> EnrollActiveDevice(Member member, SyntheticWebAuthn key, long expectedVersion)
        {
            var token = OwnerToken(member.Subject, "device.manage", stepUp: true);
            var begin = await GatewayOk("POST", $"/v1/device-enrollments?tenant_id={member.TenantId:D}", token, BeginBody(expectedVersion));
            var ceremonyId = begin.GetProperty("ceremony_id").GetGuid();
            var candidate = await GatewayOk("POST", $"/v1/device-enrollments/{ceremonyId:D}/registration?tenant_id={member.TenantId:D}",
                token, key.Response(Challenge(begin), registration: true));
            var completed = await GatewayOk("POST", $"/v1/device-enrollments/{ceremonyId:D}/candidate-proof?tenant_id={member.TenantId:D}",
                token, key.Response(Challenge(candidate), registration: false));
            Assert.Equal(expectedVersion + 1, completed.GetProperty("committed_identity_version").GetInt64());
            Assert.False(completed.GetProperty("messaging_ready").GetBoolean());
            return completed.GetProperty("device_id").GetGuid();
        }

        public async Task<Guid> ReplaceActiveDevice(Member member, Guid oldDevice, SyntheticWebAuthn oldKey, SyntheticWebAuthn newKey, long expectedVersion)
        {
            var token = OwnerToken(member.Subject, "device.manage", stepUp: true);
            var begin = await GatewayOk("POST", $"/v1/device-enrollments?tenant_id={member.TenantId:D}", token, BeginBody(expectedVersion, oldDevice));
            var ceremonyId = begin.GetProperty("ceremony_id").GetGuid();
            var candidate = await GatewayOk("POST", $"/v1/device-enrollments/{ceremonyId:D}/registration?tenant_id={member.TenantId:D}",
                token, newKey.Response(Challenge(begin), registration: true));
            var current = await GatewayOk("POST", $"/v1/device-enrollments/{ceremonyId:D}/candidate-proof?tenant_id={member.TenantId:D}",
                token, newKey.Response(Challenge(candidate), registration: false));
            var completed = await GatewayOk("POST", $"/v1/device-enrollments/{ceremonyId:D}/current-proof?tenant_id={member.TenantId:D}",
                token, oldKey.Response(Challenge(current), registration: false));
            Assert.Equal(expectedVersion + 1, completed.GetProperty("committed_identity_version").GetInt64());
            return completed.GetProperty("device_id").GetGuid();
        }

        public async Task<JsonElement> ReadPostmanOk(Guid tenantId, string token, Guid? forgedTenantHeader = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"/v1/postman?tenant_id={tenantId:D}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (forgedTenantHeader is not null) request.Headers.Add("X-Tenant-ID", forgedTenantHeader.Value.ToString("D"));
            using var response = await _gateway.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            return json.RootElement.Clone();
        }

        public async Task<JsonElement> GatewayOk(string method, string path, string token, byte[] body)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Add("Origin", Origin);
            request.Headers.Add("Idempotency-Key", Key());
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            using var response = await _gateway.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            return json.RootElement.Clone();
        }

        public async Task ExpectGatewayError(string method, string path, string token, int status, byte[]? body = null, bool withEnrollmentHeaders = false)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (withEnrollmentHeaders)
            {
                request.Headers.Add("Origin", Origin);
                request.Headers.Add("Idempotency-Key", Key());
            }
            if (body is not null)
            {
                request.Content = new ByteArrayContent(body);
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            }
            using var response = await _gateway.SendAsync(request);
            Assert.Equal((HttpStatusCode)status, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            HttpProblemContract.AssertResponse(response, json.RootElement);
        }

        public async Task ExpectGatewayRawStatus(string method, string path, string token, HttpStatusCode status)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await _gateway.SendAsync(request);
            Assert.Equal(status, response.StatusCode);
        }

        public async Task<HttpResponseMessage> SendProvisioning(string method, string path, string token, string body)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Add("Idempotency-Key", Key());
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            return await _provisioning.SendAsync(request);
        }

        public async Task ExpectProvisioningError(string method, string path, string token, int status, string body)
        {
            using var response = await SendProvisioning(method, path, token, body);
            Assert.Equal((HttpStatusCode)status, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            HttpProblemContract.AssertResponse(response, json.RootElement);
        }

        public async ValueTask DisposeAsync()
        {
            _gateway?.Dispose();
            _provisioning?.Dispose();
            if (_gatewayApp is not null) await _gatewayApp.DisposeAsync();
            if (_provisioningApp is not null) await _provisioningApp.DisposeAsync();
            await OwnerOidc.DisposeAsync();
            await OperatorOidc.DisposeAsync();
        }
    }
}
