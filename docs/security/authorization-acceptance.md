# Integrated authorization acceptance (F1.5)

F1.5 exercises the implemented F1 surfaces together across two tenants, multiple
users, separate OIDC issuers/audiences, separate PostgreSQL roles and size-one
connection pools. It tests the actual [Provisioning](provisioning-owner-access.md),
[Gateway owner-read](provisioning-owner-access.md),
[Gateway enrollment/revocation](enrollment-http.md) and
[runtime metadata](device-persistence.md) boundaries in one integrated harness.

Passing this suite does **not** implement worker delivery handlers, cross-tenant
routing, messaging endpoints, production deployment, real Safari/mobile/physical
device qualification, native agent checks or F0 ADR/security/crypto approvals.

## Topology and exercised controls

The acceptance suite in
[AuthorizationAcceptanceTests.cs](../../tests/Harness/AuthorizationAcceptanceTests.cs)
provisions two tenants (`Tenant Alpha`, `Tenant Beta`) through the unmodified
HTTPS `src/Provisioning` host and exercises the unmodified HTTPS `src/Gateway`
host with both `IdentityApi` and `EnrollmentApi` enabled, backed by two
independent ephemeral HTTPS OIDC issuers/audiences (`amdn-provisioning-api` and
`amdn-gateway-api`) and real PostgreSQL 18 roles.

| Scenario | Verified behavior |
| --- | --- |
| Two tenants and multi-user isolation | Six memberships across two tenants (including one shared external `(issuer, subject)` with distinct local user/postman IDs) resolve their own postmen; five enrolled memberships read their own device metadata; forged `X-Tenant-ID` headers and provider `tenant_id`/`user_id`/`role` claims are ignored |
| Cross-service and scope separation | Provisioning tokens fail on Gateway (401); Gateway tokens fail on Provisioning (401); `postman.read` cannot invoke enrollment (403); `device.manage` cannot read `/v1/postman` (403); Operator 2 cannot enroll into Operator 1's tenant (404); unimplemented routes remain 404 |
| Intra-tenant and cross-tenant device negatives | Same-tenant peers and foreign-tenant callers cannot revoke, replace, continue ceremonies for, or read metadata of another user's device; cross-tenant WebAuthn credential ID and public-key reuse both return 409 without disturbing the owning tenant |
| Device replacement and revocation lifecycle | Replacing Device 1 with Device 2 and then revoking Device 2 advances `identity_version` (`1 -> 2 -> 3 -> 4`), retains revoked attribution in `DeviceMetadataStore`, prevents re-revocation, replacement targeting, old-key proof verification and credential re-enrollment, while leaving peers unaffected |
| Current membership and lifecycle revocation | Revoking `tenants`, `users`, `memberships` or `postmen` for a multi-tenant user in Tenant A immediately denies previously minted unexpired tokens across `/v1/postman` (404), enrollment begin, in-flight replacement registration, revocation begin (404 for inactive tenant/user/membership; 403 for inactive postman), `PersonalPostmanStore`, `DeviceMetadataStore` and direct runtime RLS queries without affecting Tenant B (or Tenant A peers for user-scoped revocations) |
| Surface- and tenant-scoped grant revocation | Revoking `device_management_grants`, `owner_grants` or `platform_grants` denies only the targeted surface/tenant/operator without affecting unrelated tenants, surfaces or operators |
| Concurrent size-one pool reuse | Concurrent API and metadata requests reuse the runtime backend with no residual tenant/user/issuer/subject settings or visible postman/device rows; concurrent provisioning requests reuse the provisioning backend; direct enrollment authorization calls reuse a separate enrollment backend with no residual tenant/user/issuer/subject/configuration settings. Gateway enrollment also uses a size-one pool, but its backend PID is not inspected |
| Role separation and pool guards | All three guarded pools (`RuntimePool`, `ProvisioningPool`, `EnrollmentDatabase.Pool`) reject foreign logins (including the messaging and delivery logins); both identity pools reject a disposable login inheriting both runtime and provisioner roles and otherwise-valid logins owning a table in `amdn_identity`, `amdn_enrollment`, `amdn_messaging` or `amdn_delivery`, with successful opens before ownership and after cleanup; all 19 `amdn_identity` data tables enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`; no login or group role (including messaging and delivery roles) holds `SUPERUSER`/`BYPASSRLS`/`CREATEROLE`/`CREATEDB`/`REPLICATION`; cross-boundary `SET ROLE`, table and function calls return `42501` |

## Reproduce locally

Run the standard repository checks and the disposable PostgreSQL/JetStream
harness from the repository root:

```sh
make verify
make harness-test
make security-tools security
```

`make verify` additionally checks 404 responses for unmapped/unimplemented Gateway
routes (`/v1/directory`, `/v1/postman/policy`, `/v1/postman/audit`) and for the
implemented `/v1/postman`, `/v1/messages` and `/v1/inbox` routes while
`IdentityApi` and `MessagingApi` are disabled by default.

## Remaining boundaries and pending gates

- **Worker delivery and routing authorization:** F1.5 does not exercise worker
  delivery; [F3.1 delivery storage](delivery-storage.md),
  [F3.2 delivery workers](delivery-workers.md),
  [F3.3 device ack and expiry](delivery-ack-and-expiry.md) and
  [F3.4 inbox and ack HTTP](inbox-and-ack-http.md) add the opt-in
  `src/Workers` outbox relay, JetStream consumer, expiry sweep worker,
  provenance, recipient authority, `inbox.read`/`delivery.ack` checks and
  Gateway inbox/ack routes.
  [F3.5 exit-gate acceptance](f3-exit-gate-acceptance.md) owns integrated
  delivery acceptance coverage. `receipt.project` and
  [P01–P02](../../tests/Harness/README.md#evidence-and-scope) after A03/O03
  review remain pending.
- **Browser and physical-device qualification:** Real Safari, physical Android
  and iOS devices, physical FIDO2 keys and Firefox replacement remain open in
  the [browser matrix](browser-enrollment-qualification.md).
- **F0 governance and production readiness:** Proposed [ADRs](../adr/README.md),
  F0.2/F0.3/F0.4 approvals, messaging-key binding, production OIDC/TLS/hosting,
  [P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
  [native agent checks N01/N02](agent-safety.md#pending-native-checks) remain
  open.
