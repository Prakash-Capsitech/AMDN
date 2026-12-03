# Encrypted message persistence and transactional outbox (F2.3)

F2.3 adds embedded migration `009_messaging_persistence.sql`, dedicated messaging
roles in [roles.sql](../../src/Infrastructure/Identity/Migrations/roles.sql), a
guarded execute-only database pool in
[MessagingDatabase.cs](../../src/Infrastructure/Messaging/MessagingDatabase.cs),
the persistence bridge in
[MessagingStore.cs](../../src/Infrastructure/Messaging/MessagingStore.cs) and
the `DirectoryEntryProjection` model in
[EnvelopeModels.cs](../../src/Messaging/Envelopes/EnvelopeModels.cs).
See [F2.4 opt-in messaging HTTP](messaging-http.md) for the default-disabled
Gateway routes layered over this store and
[F3.2 delivery workers](delivery-workers.md) for the opt-in `src/Workers`
outbox relay and JetStream consumer.

## Schema, atomic outbox and retention triggers

Migration 009 leaves applied migrations 001–008 byte-for-byte unchanged, adds a
composite uniqueness constraint `identity_keys_owner_device_unique` on
`amdn_identity.identity_key_records(tenant_id, user_id, device_id, key_id)` and
creates five forced-RLS tables in the dedicated `amdn_messaging` schema:

- **`amdn_messaging.messaging_grants`**: explicit per-owner grants for
  `message.send`, `message.status` and `directory.resolve` (extended with
  `inbox.read` and `delivery.ack` in [F3.3](delivery-ack-and-expiry.md)), linked
  by composite foreign key to
  `amdn_identity.postmen(tenant_id, owner_user_id, postman_id)`.
  `DELETE`, `TRUNCATE`, identity mutation and any mutation of a `'revoked'`
  grant are rejected (`23514`).
- **`amdn_messaging.envelopes`**: opaque sealed ciphertext (`1..131,072` bytes)
  and server-computed `ciphertext_sha256`, server-derived sender attribution
  (`sender_user_id`, `sender_postman_id`, `sender_device_id`, `sender_key_id`),
  recipient routing snapshot (`recipient_address`, `recipient_tenant_id`,
  `recipient_user_id`, `recipient_postman_id`, `recipient_device_id`,
  `recipient_key_id`), `UNIQUE(tenant_id, sender_user_id, client_message_id)`,
  composite foreign keys to sender `postmen`, `devices` and
  `identity_key_records` and to recipient `postmen` and `identity_key_records`,
  a foreign key to `communication_addresses`, and delivery-state invariants
  (`ACCEPTED` start, permitted delivery-state transitions only, terminal states
  immutable, strictly incrementing `state_version`). There are no plaintext or
  private-key columns.
- **`amdn_messaging.delivery_events`**: append-only delivery state transitions
  per `(tenant_id, envelope_id, state_version)` starting at `(1, NULL, 'ACCEPTED', 'none')`
  and enforcing permitted state transitions for `state_version > 1`.
  `UPDATE`, `DELETE` and `TRUNCATE` are rejected (`23514`).
- **`amdn_messaging.outbox_events`**: transactional outbox carrying only
  immutable UUIDs and minimal routing references (`event_id`, `tenant_id`,
  `sender_user_id`, `envelope_id`, `event_type = 'envelope.accepted'`,
  `aggregate_version`, `recipient_tenant_id`, `recipient_user_id`,
  `recipient_device_id`, `recipient_key_id`, `status`, `attempts`, `created_at`,
  `published_at`) — **never ciphertext, plaintext or addresses**. Routing
  columns and `'published'` rows are immutable; `DELETE` and `TRUNCATE` are
  rejected (`23514`).
- **`amdn_messaging.message_commands`**: append-only exact-byte idempotency
  ledger keyed by `(tenant_id, user_id, operation, idempotency_key)` storing
  the 32-byte `request_digest`, `envelope_id` and `accepted_at`.

## Execute-only role boundary and forced RLS

All five F2.3 tables in `amdn_messaging` enable and force row-level security
(migration 011 adds three more forced-RLS tables; see
[delivery storage](delivery-storage.md)). Two
non-login, unprivileged roles separate application execution from schema
ownership:

- **`amdn_messaging_app`** (execute-only application role): has `USAGE` on
  `amdn_messaging` only (no `USAGE` on `amdn_identity`, `amdn_enrollment` or
  `amdn_delivery`),
  no table/column privileges in any schema, no `CREATE` privileges, and
  `EXECUTE` exclusively on six `SECURITY DEFINER` entry functions owned by
  `amdn_messaging_executor` (three from migration 009, the transport preflight
  from [migration 010](messaging-http.md), device acknowledgment from
  [migration 012](delivery-ack-and-expiry.md), and inbox pagination from
  [migration 013](inbox-and-ack-http.md)):
  1. `amdn_messaging.submit_message(...)`
  2. `amdn_messaging.read_message_status(...)`
  3. `amdn_messaging.resolve_directory(...)`
  4. `amdn_messaging.authorize_action(...)` ([F2.4](messaging-http.md))
  5. `amdn_messaging.acknowledge_delivery(...)` ([F3.3](delivery-ack-and-expiry.md))
  6. `amdn_messaging.read_inbox(...)` ([F3.4](inbox-and-ack-http.md))
- **`amdn_messaging_executor`** (non-owner, non-`BYPASSRLS` definer role): runs
  under forced RLS (`executor_scope` on `amdn_messaging.*`) with no direct
  table or column privileges on `amdn_identity.*`. It calls the narrow
  owner-defined helper `amdn_messaging.messaging_context` to verify active
  tenant/user/membership/postman rows (`FOR SHARE`) and set transaction-local
  `amdn.*` context, `amdn_messaging.lock_sender_key` to verify and lock the
  sender's active device and messaging key (`FOR SHARE`), and
  `amdn_messaging.resolve_recipient_snapshot` for exact-address active
  `receive_enabled` recipient snapshots (`FOR SHARE`), preventing directory
  enumeration or cross-tenant table scans (plus F3.3/F3.4 recipient-ack and
  inbox-read helpers and forced-RLS `inbox_deliveries`/`delivery_receipts`
  access; see [F3.3](delivery-ack-and-expiry.md) and
  [F3.4](inbox-and-ack-http.md)).

In `submit_message`, locking the sender's active `message.send` grant
`FOR UPDATE` serializes concurrent retries and grant revocation,
`lock_sender_key` locks the active sender device and active bound messaging key
`FOR SHARE` to serialize concurrent revocation, exact-byte idempotency
(`request_digest`) is checked, `resolve_recipient_snapshot` collapses unknown,
inactive and `receive_enabled = false` recipients to `not_found` (`404`,
matching threat model T13) before verifying the expected `(device_id, key_id,
encryption_profile)` snapshot, and `envelopes`, `delivery_events`,
`outbox_events` and `message_commands` commit atomically in one transaction.

[MessagingDatabase.cs](../../src/Infrastructure/Messaging/MessagingDatabase.cs),
[IdentityDatabase.cs](../../src/Infrastructure/Identity/IdentityDatabase.cs),
[EnrollmentDatabase.cs](../../src/Enrollment/EnrollmentDatabase.cs) and
[DeliveryDatabase.cs](../../src/Infrastructure/Messaging/DeliveryDatabase.cs) enforce
mutual role non-overlap, reject table ownership across `amdn_identity`,
`amdn_enrollment`, `amdn_messaging` and `amdn_delivery`, disable startup `Options` and reject
sync connection opens. Before applying migration 009 via
[applying migrations](identity-persistence.md#applying-migrations), rerun
[roles.sql](../../src/Infrastructure/Identity/Migrations/roles.sql) and
provision a distinct non-privileged login inheriting only `amdn_messaging_app`
(`WITH INHERIT TRUE, SET FALSE`).

## Store bridge

[MessagingStore.cs](../../src/Infrastructure/Messaging/MessagingStore.cs)
bridges `MessagingDatabase.Pool` (Gateway maps HTTP routes over it only when
`MessagingApi` is explicitly enabled; see [F2.4](messaging-http.md)):

- Validates `VerifiedExternalSubject`, tenant/envelope UUIDs, idempotency keys
  (16–128 visible ASCII bytes), normalized addresses and F2.2
  [MessageSubmissionParser](../../src/Messaging/Envelopes/MessageSubmissionParser.cs)
  (including the fail-closed default `EnvelopeValidationPolicy`) **before**
  opening a database connection.
- Checks `policy.IsProfileAllowed` on `ResolveDirectoryAsync` so keys with
  unapproved encryption profiles fail closed (`404`).

## Evidence and remaining work

- `make verify` runs [EnvelopeValidationTests.cs](../../tests/Integration/EnvelopeValidationTests.cs)
  (including `DirectoryEntryProjection` and `MessagingStore.IsValidIdempotencyKey`
  invariants) and [test_harness_runner.py](../../tests/Repository/test_harness_runner.py)
  (verifying redaction of all disposable harness secrets including
  `MessagingAppPassword`).
- `make harness-test` runs [MessagingPersistenceTests.cs](../../tests/Harness/MessagingPersistenceTests.cs),
  [AuthorizationAcceptanceTests.cs](../../tests/Harness/AuthorizationAcceptanceTests.cs)
  and [MessagingKeyPersistenceTests.cs](../../tests/Harness/MessagingKeyPersistenceTests.cs)
  against real PostgreSQL 18 covering:
  - two-tenant (`Tenant A` -> `Tenant B`) directory resolution, encrypted
    submission, atomic `envelopes` + `delivery_events` + `outbox_events` +
    `message_commands` commit, ciphertext digest verification, outbox
    no-ciphertext schema assertion, AEAD-sealed plaintext canary round-trip and
    illicit `"plaintext"` field rejection (`400`, zero rows);
  - fail-closed default encryption-profile policy (`400` / `404`, zero rows);
  - exact-byte idempotent replay (`Replayed = true`, no duplicate rows), `409`
    on modified bytes for the same key and `409` on `client_message_id` reuse;
  - **atomic outbox failure rollback** (injected `BEFORE INSERT` failure on
    `outbox_events` leaves 0 rows across all four tables; retry succeeds);
  - recipient unknown address (`404`), `receive_enabled = false` (`404` on both
    directory and submit), stale `expected_device_id`/`expected_key_id`/profile
    (`409`) and cascaded device/key revocation (`404`);
  - missing/expired/revoked sender grants (`403`), revoked sender key (`403`,
    including concurrent revocation serialized by `FOR SHARE`), revoked
    membership (`404`, including blocking replay), same-tenant and cross-tenant
    status isolation (`404`);
  - size-one pool reuse under concurrent two-tenant load with zero residual
    `amdn.*` settings, role/pool boundary rejection of all foreign logins and
    temporary `amdn_messaging` table ownership, forced RLS across all 8 `amdn_messaging` tables,
    retention/immutability triggers and `SIGKILL` PostgreSQL restart durability.

See [F2.4 opt-in messaging HTTP](messaging-http.md) for the default-disabled
Gateway routes and migration 010 preflight (`amdn_messaging.authorize_action`)
layered over `MessagingStore`,
[F2.5 candidate client crypto acceptance](f2-client-crypto-acceptance.md) for
the candidate `ts-mls 1.6.4` adapter and two-tenant exit-gate proof, the
[F3 plan](../plan/f3.md) for F3 delivery progress, and the
[F2 plan](../plan/f2.md) for remaining F2 work: peer verification UI,
key-binding ceremonies, Proposed
[ADRs](../adr/README.md), E01–E06, A01–A07,
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
