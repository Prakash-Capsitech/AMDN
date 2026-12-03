# Messaging-key and address persistence foundation (F2.1)

F2.1 adds embedded migration `008_messaging_keys.sql`, deterministic key
fingerprint helpers in [MessagingKeyMetadata.cs](../../src/Identity/Devices/MessagingKeyMetadata.cs)
and an internal membership-scoped metadata reader in
[MessagingKeyStore.cs](../../src/Infrastructure/Identity/MessagingKeyStore.cs).
No HTTP route, key-binding ceremony, directory resolution API or messaging
submission endpoint is exposed in this slice. Completing F1.4 WebAuthn
enrollment still leaves `messaging_ready: false`.

## Records, constraints and device-revocation cascade

Migration 008 adds `amdn_identity.identity_key_records` and
`amdn_identity.communication_addresses` without modifying applied migrations
001–007. See [applying migrations](identity-persistence.md#applying-migrations)
for the deployment runner and checksum ledger.

### `amdn_identity.identity_key_records`

- Binds an immutable server-generated `key_id` to `(tenant_id, user_id, device_id)`
  via a composite foreign key to `amdn_identity.devices(tenant_id, user_id, device_id)`.
- Insert trigger `amdn_identity.preserve_identity_key` takes `FOR SHARE` on the
  referenced device and requires `devices.status = 'credential_active'` plus
  active tenant, user, membership and postman rows. Pending, abandoned or
  revoked devices cannot receive a messaging key.
- `profile` checks syntactic versioned identifier form
  (`^[a-z0-9][a-z0-9.-]{0,58}/[1-9][0-9]{0,3}$`, 3–64 bytes). This is storage
  syntax only, **not** an approved production profile allowlist.
- `public_key_bytes` stores public messaging key/package bytes only (32–4,096
  bytes). There is no private-key, plaintext or recovery column.
- `key_fingerprint` is always overwritten on insert with a server-computed
  domain-separated SHA-256 digest:
  `SHA256("amdn-key-v1|" || tenant_id || "|" || user_id || "|" || device_id || "|" || profile || "|" || public_key_bytes)`.
  Fixed-width lowercase canonical UUIDs and delimiter-free profiles prevent
  concatenation ambiguity; callers cannot supply a mismatched fingerprint.
  `MessagingKeyFingerprint.Compute` implements the same canonical binding for
  tests and future independent peer-verification UX (final display encoding
  remains pending E02 review).
- Enforces at most one `'active'` key per `(tenant_id, user_id)` (`UNIQUE`
  partial index) and global `key_fingerprint` uniqueness across both active and
  retained revoked rows. The unique `identity_keys_public_key_sha256` index on
  `sha256(public_key_bytes)` prevents byte reuse independently of profile, user,
  tenant or revocation state. Its bounded 32-byte digest entries accommodate
  incompressible 4,096-byte keys without indexing the raw key bytes.
- `DELETE`, `TRUNCATE`, column mutation and reactivation from `'revoked'` are
  rejected (`23514`); attribution is retained permanently.
- `AFTER UPDATE OF status ON amdn_identity.devices` fires the narrow
  `SECURITY DEFINER` trigger `amdn_identity.revoke_device_messaging_keys`
  (owned by `amdn_identity_owner`, pinned `search_path=pg_catalog,pg_temp`, no
  application `EXECUTE` grants) whenever a device transitions to `'revoked'`.
  Replacing or revoking a device through F1.4 WebAuthn ceremonies therefore
  **atomically revokes its active messaging key in the same transaction**
  without granting `amdn_identity_ceremony_executor` privileges on
  `identity_key_records`.

### `amdn_identity.communication_addresses`

- Binds an immutable `address_id` and canonical lowercase ASCII
  `normalized_address` (5–254 bytes, rejecting `..` and numeric/hex terminal
  DNS labels) to `(tenant_id, user_id, postman_id)` via a composite foreign key
  to `amdn_identity.postmen(tenant_id, owner_user_id, postman_id)`.
- Requires active tenant, user, membership and postman rows on insert, enforces
  at most one `'active'` address per `(tenant_id, user_id)` and retains
  `UNIQUE(normalized_address)` across active and `'revoked'` rows so a revoked
  address cannot be silently reassigned to another owner or tenant. Final A02
  normalization and quarantine policy remains open.
- `DELETE`, `TRUNCATE`, binding mutation and reactivation from `'revoked'` are
  rejected (`23514`).

## Role and read boundary

Both tables enable and force RLS. `amdn_identity_owner` has an explicit owner
policy. All privileges on both tables and all three trigger functions are
revoked from `PUBLIC`, `amdn_identity_runtime`, `amdn_identity_provisioner`,
`amdn_identity_enrollment` and `amdn_identity_ceremony_executor`.

`amdn_identity_runtime` receives `SELECT` only on the listed columns, governed
by `runtime_scope` RLS requiring `amdn_identity.active_context(tenant_id, user_id)`
and an active personal postman. No application role gains `INSERT`, `UPDATE`,
`DELETE` or `TRUNCATE`.

`MessagingKeyStore` (`ReadKeyAsync`, `ReadActiveKeyAsync`, `ReadAddressAsync`)
resolves current membership through `resolve_membership`, applies
transaction-local context and reads only the verified owner's records on the
guarded runtime pool. `ReadActiveKeyAsync` additionally joins
`amdn_identity.devices` on `status = 'credential_active'` as defense in depth.
The store is not registered with Gateway; key-binding ceremonies remain pending,
while [F2.4](messaging-http.md) enforces separate authorization policies, grants
and an explicit opt-in profile allowlist for directory and messaging routes.

## Evidence and remaining work

- `make verify` runs [MessagingKeyFingerprintTests.cs](../../tests/Integration/MessagingKeyFingerprintTests.cs)
  checking deterministic domain-separated fingerprints, component sensitivity
  and strict profile/address syntax validation (including trailing-newline rejection).
- `make harness-test` runs [MessagingKeyPersistenceTests.cs](../../tests/Harness/MessagingKeyPersistenceTests.cs)
  against real PostgreSQL 18 covering migration 008, forced RLS, two-tenant and
  same-tenant isolation, size-one pool reuse, missing/partial/mismatched
  context, cancellation rollback, inactive-owner hiding, active-device and
  forged-fingerprint enforcement, retained uniqueness across profiles and owners
  before and after revocation, insertion and byte-identical readback of random
  incompressible 4,096-byte keys with duplicate rejection, no address reassignment,
  application-role denials, and **end-to-end Gateway HTTPS WebAuthn device
  replacement and revocation atomically revoking bound messaging keys**.
- All key and address inserts in these tests use the trusted migration owner as
  **synthetic storage setup**, not a live key-binding ceremony or public
  directory API.

See [F2.2 envelope validation](envelope-validation.md) for the pure-domain
parser and fail-closed profile allowlist policy,
[F2.3 encrypted message persistence and transactional outbox](messaging-persistence.md)
for migration 009 and the messaging store,
[F2.4 opt-in messaging HTTP](messaging-http.md) for the default-disabled Gateway
routes and migration 010 preflight,
[F2.5 candidate client crypto acceptance](f2-client-crypto-acceptance.md) for
the candidate `ts-mls 1.6.4` adapter and two-tenant exit-gate proof, the
[F2 plan](../plan/f2.md) for overall F2 scope, and the
[F3 plan](../plan/f3.md) for F3 delivery progress. Key-binding proof ceremonies,
independent peer verification UI, Proposed [ADRs](../adr/README.md),
E01–E06, A01–A07, [P01–P03](../../tests/Harness/README.md#evidence-and-scope)
and [native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
