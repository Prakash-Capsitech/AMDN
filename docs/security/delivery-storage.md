# Durable delivery storage and worker execution boundary (F3.1)

F3.1 adds embedded migration `011_delivery_storage.sql`, dedicated delivery
worker roles in [roles.sql](../../src/Infrastructure/Identity/Migrations/roles.sql),
a guarded execute-only database pool in
[DeliveryDatabase.cs](../../src/Infrastructure/Messaging/DeliveryDatabase.cs)
and a typed persistence bridge in
[DeliveryStore.cs](../../src/Infrastructure/Messaging/DeliveryStore.cs).
No running JetStream relay/consumer loop (`src/Workers`) or Gateway inbox/ack
HTTP route (`GET /v1/inbox`, `POST /v1/deliveries/{id}/ack`) is enabled here.

## Tables, forced RLS and triggers

Migration 011 leaves applied migrations 001–010 byte-for-byte unchanged, creates
the dedicated `amdn_delivery` schema for worker entry functions, and adds three
forced-RLS tables in `amdn_messaging` (bringing `amdn_messaging` to eight
forced-RLS tables):

- **`amdn_messaging.inbox_deliveries`**: recipient-scoped durable deliveries
  carrying opaque sealed ciphertext (`1..131,072` bytes), server-computed
  `ciphertext_sha256`, immutable sender and recipient attribution,
  `UNIQUE(tenant_id, envelope_id)` deduplication, composite foreign keys to
  `amdn_messaging.envelopes`, `amdn_identity.postmen` and
  `amdn_identity.identity_key_records`, and trigger `preserve_inbox_delivery`
  enforcing `INBOX_STORED` start, immutable payload/identity, terminal
  immutability (`DEVICE_ACKED`, `EXPIRED`), monotonic `state_version` and no
  `DELETE`/`TRUNCATE` (`23514`).
- **`amdn_messaging.processed_events`**: append-only deduplication ledger keyed
  by `event_id` recording `inbox_stored`, `failed_permanent` or `expired`
  outcomes. `UPDATE`, `DELETE` and `TRUNCATE` are rejected (`23514`).
- **`amdn_messaging.delivery_receipts`**: append-only device storage receipts
  (`receipt_kind = 'device_stored'`) keyed by `(tenant_id, delivery_id,
  receipt_kind)` for natural idempotency in F3.3/F3.4. `UPDATE`, `DELETE` and
  `TRUNCATE` are rejected (`23514`).

## Execute-only worker role boundary

Two non-login, unprivileged roles isolate background delivery workers from
Gateway application roles and schema ownership:

- **`amdn_delivery_worker`** (execute-only worker login group): has `USAGE` on
  `amdn_delivery` only (no `USAGE` on `amdn_identity`, `amdn_enrollment` or
  `amdn_messaging`), zero table/column privileges in any schema, zero `CREATE`
  privileges, and `EXECUTE` exclusively on five `SECURITY DEFINER` entry
  functions owned by `amdn_delivery_executor` (four from migration 011 plus the
  expiry sweep entry from [migration 012](delivery-ack-and-expiry.md)):
  1. `amdn_delivery.claim_pending_outbox(limit)` — claims up to 100 pending
     `outbox_events` routing records (`FOR UPDATE SKIP LOCKED`, zero ciphertext).
  2. `amdn_delivery.mark_outbox_published(event_id)` — marks outbox `'published'`
     and advances `ACCEPTED -> QUEUED` only; late publication confirmation never
     regresses `INBOX_STORED` or terminal states.
  3. `amdn_delivery.deliver_to_inbox(...)` — narrow cross-tenant routing
     function verifying exact `(event_id, sender_tenant_id, envelope_id)`
     provenance and immutable recipient `(tenant, user, device, key)` claims
     against `outbox_events` and `envelopes`, deduplicating on `processed_events`,
     checking server UTC expiry after locking the envelope and again after
     recipient authorization locks, verifying current recipient membership,
     `receive_enabled`, active device and active key under `FOR SHARE`
     (`policy_denied` / `identity_changed`), and atomically committing
     `inbox_deliveries`, `processed_events` and `INBOX_STORED` under
     transaction-local recipient RLS context.
  4. `amdn_delivery.record_delivery_failure(event_id, sender_tenant_id, envelope_id, reason)` —
     records `retry_exhausted` or `routing_unavailable` only while `envelopes`
     is `ACCEPTED` or `QUEUED` (never turns `INBOX_STORED` into `FAILED`).
  5. `amdn_delivery.expire_due_deliveries(limit)` ([F3.3](delivery-ack-and-expiry.md)) —
     sweeps due `INBOX_STORED` and pre-inbox `ACCEPTED`/`QUEUED` rows to
     `EXPIRED` under deadlock-free lock ordering.
- **`amdn_delivery_executor`** (non-owner, non-`BYPASSRLS` definer role): has
  zero table/column privileges on `amdn_identity.*` and only forced-RLS
  `SELECT, INSERT` on `amdn_messaging.inbox_deliveries` and
  `amdn_messaging.processed_events`.

[DeliveryDatabase.cs](../../src/Infrastructure/Messaging/DeliveryDatabase.cs),
[MessagingDatabase.cs](../../src/Infrastructure/Messaging/MessagingDatabase.cs),
[IdentityDatabase.cs](../../src/Infrastructure/Identity/IdentityDatabase.cs) and
[EnrollmentDatabase.cs](../../src/Enrollment/EnrollmentDatabase.cs) enforce
mutual role non-overlap across all schemas and logins. Before applying
migration 011 via [applying migrations](identity-persistence.md#applying-migrations),
rerun [roles.sql](../../src/Infrastructure/Identity/Migrations/roles.sql) and
provision a distinct non-privileged login inheriting only `amdn_delivery_worker`
(`WITH INHERIT TRUE, SET FALSE`).

## Evidence and remaining work

- `make verify` runs [test_harness_runner.py](../../tests/Repository/test_harness_runner.py)
  verifying redaction of all 10 disposable harness secrets including
  `DeliveryWorkerPassword`.
- `make harness-test` runs [DeliveryStorageTests.cs](../../tests/Harness/DeliveryStorageTests.cs),
  [AuthorizationAcceptanceTests.cs](../../tests/Harness/AuthorizationAcceptanceTests.cs)
  and [MessagingPersistenceTests.cs](../../tests/Harness/MessagingPersistenceTests.cs)
  against real PostgreSQL 18 covering outbox claiming, `ACCEPTED -> QUEUED ->
  INBOX_STORED` progression, idempotent duplicate redelivery, late `QUEUED`
  non-regression, forged broker routing rejection, post-inbox failure refusal,
  `policy_denied` / `identity_changed` / `retry_exhausted` failure transitions,
  post-lock expiry recheck races, narrowed `advance_envelope_state` transitions,
  size-one pool reuse, all pool guards and retention/immutability triggers.

See [F3.2 delivery workers](delivery-workers.md) for the opt-in `src/Workers`
outbox relay and JetStream consumer layered over this store,
[F3.3 device ack and expiry](delivery-ack-and-expiry.md) for locked device
acknowledgments and `ExpirySweepWorker`,
[F3.4 inbox and ack HTTP](inbox-and-ack-http.md) for opt-in Gateway inbox and
ack routes, and the [F3 plan](../plan/f3.md) for remaining work (F3.5).
Two-tenant F3 exit-gate acceptance, key-binding ceremonies, Proposed
[ADRs](../adr/README.md), E01–E06, A01–A07,
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
