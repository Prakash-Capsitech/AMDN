# Opt-in outbox relay and JetStream delivery workers (F3.2)

F3.2 wires opt-in background delivery workers into `src/Workers`
([DeliveryWorkerHost.cs](../../src/Workers/DeliveryWorkerHost.cs),
[DeliveryWorkerSettings.cs](../../src/Workers/DeliveryWorkerSettings.cs),
[DeliveryBrokerJob.cs](../../src/Workers/DeliveryBrokerJob.cs),
[OutboxRelayWorker.cs](../../src/Workers/OutboxRelayWorker.cs) and
[InboxDeliveryWorker.cs](../../src/Workers/InboxDeliveryWorker.cs)) over
F3.1's execute-only [DeliveryDatabase](../../src/Infrastructure/Messaging/DeliveryDatabase.cs)
/ [DeliveryStore](../../src/Infrastructure/Messaging/DeliveryStore.cs) and
pinned `NATS.Net 3.3.2`. Workers remain **disabled by default**; see
[F3.3 device ack and expiry](delivery-ack-and-expiry.md) for device
acknowledgments and `ExpirySweepWorker`, and
[F3.4 inbox and ack HTTP](inbox-and-ack-http.md) for opt-in Gateway inbox and
ack routes; two-tenant F3 exit-gate acceptance remains pending (`F3.5`).

## Configuration and ciphertext-free broker contract

`DeliveryWorkers` uses `ErrorOnUnknownConfiguration = true` and
`ValidateOnStart`:

- When `Enabled = false` (default): all fields must remain empty/zero and no
  background worker, database pool or NATS client is registered.
- When `Enabled = true`: requires a valid PostgreSQL connection string with no
  startup `Options` (validated on physical open by `DeliveryDatabase.Pool` as
  an execute-only `amdn_delivery_worker` login), an authenticated `nats://` or
  `tls://` URL without whitespace/control characters, userinfo, non-root path
  (`""` or `"/"` only), query, fragment or port `0`, a non-empty `NatsAuthToken`
  without control characters,
  strict `StreamName` / `SubjectName` (no wildcards) / `ConsumerName`, and
  bounded `MaximumPoolSize` (`1..20`), `BatchSize` (`1..100`), `PollIntervalMs`
  (`50..60000`), `MaxDeliverAttempts` (`1..20`) and `AckWaitSeconds` (`1..300`).
- [DeliveryBrokerJob.cs](../../src/Workers/DeliveryBrokerJob.cs) publishes and
  strictly parses **only seven canonical non-empty UUIDs** (`event_id`,
  `sender_tenant_id`, `envelope_id`, `recipient_tenant_id`,
  `recipient_user_id`, `recipient_device_id`, `recipient_key_id`) — **never
  ciphertext, plaintext, addresses or credentials**.

## At-least-once relay and idempotent inbox delivery

- **`OutboxRelayWorker` / `OutboxRelayProcessor`**: claims pending outbox rows
  via `DeliveryStore.ClaimPendingOutboxAsync`, publishes each ciphertext-free
  `DeliveryBrokerJob` to JetStream file storage (`MaxBytes = 16 MiB`, single
  replica) with `MsgId = event_id`, waits
  for broker `PubAck` (`EnsureSuccess()`), and only then calls
  `DeliveryStore.MarkOutboxPublishedAsync` (`ACCEPTED -> QUEUED`, never
  regressing `INBOX_STORED`).
- **`InboxDeliveryWorker` / `InboxDeliveryProcessor`**: consumes messages from
  the durable explicit-ack JetStream consumer (with both broker `MaxAckPending`
  and consumer prefetch `MaxMsgs` bounded to `BatchSize`), terminates malformed
  poison messages via `AckTerminateAsync` without touching PostgreSQL, calls
  `DeliveryStore.DeliverToInboxAsync` (which verifies immutable outbox/envelope
  provenance, deduplicates on `processed_events`, checks post-lock expiry and
  recipient authority, and commits `inbox_deliveries` + `INBOX_STORED`
  atomically), and acknowledges the broker message (`AckAsync`) **only after**
  PostgreSQL commits. Broker ACK never produces `DEVICE_ACKED`. Transient
  database errors schedule redelivery (`NakAsync`) with bounded exponential
  backoff derived from `PollIntervalMs` (`PollIntervalMs * 2^(delivered - 1)`,
  capped by `AckWaitSeconds`) up to `MaxDeliverAttempts` and attempt
  `RecordDeliveryFailureAsync(..., "retry_exhausted")` when the retry budget is
  exhausted. Envelopes stranded in `QUEUED` past `MaxDeliverAttempts` during a
  prolonged database outage rely on F3.3 expiry/sweep handling.

## Evidence and remaining work

- `make verify` runs [DeliveryWorkerConfigurationTests.cs](../../tests/Integration/DeliveryWorkerConfigurationTests.cs)
  covering startup rejection of invalid/inconsistent settings, valid `NatsUrl`
  forms, default-disabled zero-worker startup, unknown-key rejection, strict
  `DeliveryBrokerJob` JSON parsing, bounded exponential retry backoff
  (`CalculateRetryDelay`) and clean shutdown cancellation during
  topology-initialization retries.
- `make harness-test` runs [DeliveryWorkerTests.cs](../../tests/Harness/DeliveryWorkerTests.cs)
  against real PostgreSQL 18 and NATS JetStream covering:
  - two-tenant end-to-end relay & delivery via the real `DeliveryWorkerHost`
    (`ACCEPTED -> QUEUED -> INBOX_STORED`, `delivered: false`), direct
    inspection of the JetStream stream proving zero ciphertext/plaintext on the
    broker, and AEAD decryption of stored `inbox_deliveries.ciphertext`;
  - bounded consumer `MaxAckPending == BatchSize`, duplicate broker publish
    (distinct stream sequences), forged `RecipientUserId` job (`conflict`) and
    malformed JSON poison message (`malformed`) yielding exact 1
    `inbox_deliveries` row and 1 `processed_events` row;
  - `SIGKILL` crash and restart of **both** PostgreSQL and NATS JetStream
    between outbox publication and consumption, verifying durable recovery into
    `inbox_deliveries`.

See [F3.3 device ack and expiry](delivery-ack-and-expiry.md) for locked
acknowledgments and `ExpirySweepWorker`,
[F3.4 inbox and ack HTTP](inbox-and-ack-http.md) for opt-in Gateway inbox/ack
HTTP routes, and the [F3 plan](../plan/f3.md) for remaining work: F3.5
two-tenant F3 exit-gate acceptance, key-binding ceremonies, Proposed
[ADRs](../adr/README.md), E01–E06, A01–A07,
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
