# Device acknowledgment, expiry and race handling (F3.3)

F3.3 adds recipient device acknowledgment, post-lock expiry race handling and
the opt-in expiry sweep worker across migration
[012_ack_and_expiry.sql](../../src/Infrastructure/Identity/Migrations/012_ack_and_expiry.sql),
[EnvelopeModels.cs](../../src/Messaging/Envelopes/EnvelopeModels.cs)
(`DeliveryReceiptProjection`),
[MessagingDatabase.cs](../../src/Infrastructure/Messaging/MessagingDatabase.cs),
[MessagingStore.cs](../../src/Infrastructure/Messaging/MessagingStore.cs),
[DeliveryDatabase.cs](../../src/Infrastructure/Messaging/DeliveryDatabase.cs),
[DeliveryStore.cs](../../src/Infrastructure/Messaging/DeliveryStore.cs) and
[ExpirySweepWorker.cs](../../src/Workers/ExpirySweepWorker.cs). Applied
migrations `001`–`011` remain byte-for-byte unchanged. See
[F3.4 inbox and ack HTTP](inbox-and-ack-http.md) for the opt-in Gateway inbox
and ack routes.

`DEVICE_ACKED` means the addressed active device claims durable sealed storage
of the ciphertext envelope; it **never** means decryption, reading or backup.

## Locked conditional ack and post-lock expiry races

- `amdn_messaging.messaging_grants` expands its allowed action set to include
  `inbox.read` and `delivery.ack`, and `amdn_messaging.authorize_action`
  accepts both for F3.4 transport preflight.
- `amdn_messaging.acknowledge_delivery(tenant, issuer, subject, delivery_id, device_id, receipt_kind)`
  is owned by `amdn_messaging_executor`, executable only by `amdn_messaging_app`
  (and `amdn_identity_owner`), and runs under forced RLS on
  `inbox_deliveries` and `delivery_receipts`:
  1. Verifies active `(tenant, user, membership, postman)` context via
     `amdn_messaging.messaging_context` (`not_found` -> `404` otherwise).
  2. Verifies an active unexpired `delivery.ack` grant (`forbidden` -> `403`).
  3. Locks the caller's `inbox_deliveries` row `FOR UPDATE` under forced RLS
     (`not_found` -> `404` for missing, foreign-tenant or same-tenant other-user
     deliveries).
  4. Verifies `device_id` matches `inbox_deliveries.recipient_device_id` and
     `FOR SHARE`-locks the active `credential_active` device and `active`
     addressed messaging key via owner-defined
     `amdn_messaging.lock_recipient_device_key` (`forbidden` -> `403` for wrong,
     revoked or replacement devices and revoked keys, without mutating state).
  5. Obtains authoritative server UTC decision time (`clock_timestamp()`)
     **strictly after** all row locks:
     - If already `DEVICE_ACKED`: returns the original `delivery_receipts` row
       idempotently (`200`, `duplicate: true`) even after `expires_at` has
       passed, provided the same addressed device and key remain authorized.
     - If `EXPIRED`: returns `409` (`reason: "expired"`).
     - If `INBOX_STORED` and `now >= expires_at`: atomically advances both
       `inbox_deliveries` (`INBOX_STORED -> EXPIRED`) and sender `envelopes`
       (`INBOX_STORED -> EXPIRED`, `reason = 'expired'`) plus immutable
       `delivery_events`, commits, and returns `409` (`reason: "expired"`).
     - If `INBOX_STORED` and `now < expires_at`: atomically inserts the
       append-only `delivery_receipts` row, advances `inbox_deliveries`
       (`INBOX_STORED -> DEVICE_ACKED`) and sender `envelopes`
       (`INBOX_STORED -> DEVICE_ACKED`, `reason = 'none'`) plus
       `delivery_events`, and returns `200` with `DeliveryReceiptProjection`
       (`delivered: true` on subsequent sender `ReadStatusAsync`).
- Cross-tenant sender synchronization runs through owner-defined internal helper
  `amdn_messaging.complete_inbox_envelope_state`, which rechecks
  `amdn_identity.active_context(recipient_tenant_id, recipient_user_id)` and is
  revoked from `PUBLIC`, `amdn_messaging_app` and `amdn_delivery_worker`.

## Deadlock-free expiry sweep worker

- `amdn_delivery.expire_due_deliveries(limit)` (owned by
  `amdn_delivery_executor`, executable by `amdn_delivery_worker` and
  `amdn_identity_owner`) delegates to owner-defined
  `amdn_delivery.sweep_due_expiries`:
  - **Pass 1** captures a pass cutoff `v_cutoff := clock_timestamp()` so the
    `inbox_deliveries_expiring` partial index bounds the scan
    (`expires_at <= v_cutoff`), locks due `INBOX_STORED` rows with
    `FOR UPDATE SKIP LOCKED` on `inbox_deliveries` **first**, rechecks
    post-lock server time (`clock_timestamp()`), transitions `inbox_deliveries`
    to `EXPIRED`, and locks/transitions the sender `envelopes` row **second** —
    matching `acknowledge_delivery`'s lock order (`inbox_deliveries` ->
    `envelopes`) to prevent AB-BA deadlocks.
  - **Pass 2** captures a pass cutoff `v_cutoff := clock_timestamp()` so the
    `envelopes_expiring` partial index bounds the scan (`expires_at <= v_cutoff`),
    locks due pre-inbox `ACCEPTED` / `QUEUED` rows on `envelopes` with
    `FOR UPDATE SKIP LOCKED`, rechecks post-lock server time
    (`clock_timestamp()`), and transitions them to `EXPIRED`
    (`reason = 'expired'`) without touching `inbox_deliveries`, `DEVICE_ACKED`
    or `FAILED`.
- Partial indexes `inbox_deliveries_expiring` and `envelopes_expiring` keep
  sweeps bounded to non-terminal rows.
- [ExpirySweepWorker](../../src/Workers/ExpirySweepWorker.cs) /
  `ExpirySweepProcessor` is registered by
  [DeliveryWorkerHost](../../src/Workers/DeliveryWorkerHost.cs) only when
  `DeliveryWorkers:Enabled = true` (disabled by default) and runs independently
  of broker availability.
- [MessagingDatabase.Pool](../../src/Infrastructure/Messaging/MessagingDatabase.cs)
  (expanded to its 6-function allowlist in [F3.4](inbox-and-ack-http.md))
  and [DeliveryDatabase.Pool](../../src/Infrastructure/Messaging/DeliveryDatabase.cs)
  (exact 5-function allowlist) enforce their execute-only allowlists; workers have no
  permission to invoke `acknowledge_delivery` or produce `DEVICE_ACKED`.

## Evidence and remaining work

- `make verify` runs [DeliveryWorkerConfigurationTests.cs](../../tests/Integration/DeliveryWorkerConfigurationTests.cs)
  covering `DeliveryReceiptProjection` canonical invariants, opt-in
  `ExpirySweepWorker` host registration and clean shutdown cancellation.
- `make harness-test` runs [DeliveryAckAndExpiryTests.cs](../../tests/Harness/DeliveryAckAndExpiryTests.cs)
  against real PostgreSQL 18 covering:
  - `INBOX_STORED -> DEVICE_ACKED` receipt creation, sender `delivered: true`,
    `delivery_receipts` immutability, immunity of `DEVICE_ACKED` to expiry
    sweeps, and post-expiry idempotent duplicate ack replay;
  - real concurrent lock-wait post-lock expiry race returning `409` and
    atomically transitioning both `inbox_deliveries` and `envelopes` to
    `EXPIRED`;
  - denial (`403`/`404`) without state mutation for missing `delivery.ack`
    grants, cross-tenant/same-tenant-other-user callers, wrong devices, revoked
    keys, revoked devices and replacement devices (including blocking post-revocation
    receipt replay);
  - hosted `ExpirySweepWorker` sweeping due `ACCEPTED`, `QUEUED` and
    `INBOX_STORED` items while preserving unexpired rows, safe late publish/delivery
    on already-expired envelopes, concurrent ack + expiry sweep deadlock freedom,
    and strict role/function privilege isolation.

See [F3.4 inbox and ack HTTP](inbox-and-ack-http.md) for the opt-in Gateway
`GET /v1/inbox` and `POST /v1/deliveries/{id}/ack` routes, and the
[F3 plan](../plan/f3.md) for remaining work: F3.5 two-tenant F3
exit-gate acceptance, key-binding ceremonies, Proposed
[ADRs](../adr/README.md), E01–E06, A01–A07,
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
