# Two-tenant F3 exit-gate acceptance (F3.5)

F3.5 proves the full F3 durable delivery, outbox relay, inbox pagination,
offline client decryption, device storage receipt and crash-recovery loop across
two tenants in
[F3ExitGateAcceptanceTests.cs](../../tests/Harness/F3ExitGateAcceptanceTests.cs),
reusing the retained F2.5 candidate `ts-mls 1.6.4` adapter
([mls-adapter.mjs](../../clients/crypto/mls-adapter.mjs),
`PRODUCTION_APPROVED = false`) and probe
([f2-acceptance-probe.mjs](../../clients/crypto/f2-acceptance-probe.mjs))
without modifying lockfiles or applied migrations `001`–`013`.

`DEVICE_ACKED` means durable sealed storage on the addressed active device,
never decryption or reading. This slice completes the repository's F3
implementation proof while keeping F0 approvals, Proposed
[ADRs](../adr/README.md), E01–E06, A01–A07, key-binding ceremonies,
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) explicitly open.

## End-to-end scope verified

`make harness-test` runs
[F3ExitGateAcceptanceTests.cs](../../tests/Harness/F3ExitGateAcceptanceTests.cs)
against real Gateway Kestrel HTTPS (`MessagingApi:Enabled = true`,
`AllowedEncryptionProfiles: ["amdn-mls-candidate/1"]`), real opt-in
`AMDN.Workers` (`OutboxRelayWorker`, `InboxDeliveryWorker`,
`ExpirySweepWorker`), disposable HTTPS OIDC tokens, PostgreSQL 18 and NATS
JetStream covering:

1. **Bidirectional two-tenant MLS delivery, inbox pagination, ack and expiry
   (`TwoTenantMlsGatewayWorkersInboxAckExpiryAndZeroPlaintextEndToEnd`):**
   - Provisions Tenant A (`alice`) and Tenant B (`bob`) with active devices and
     real `ts-mls 1.6.4` KeyPackages, asserting byte-for-byte `amdn-key-v1`
     fingerprint parity between client and PostgreSQL.
   - Alice resolves Bob via HTTPS `GET /v1/directory/{address}`, verifies Bob's
     fingerprint out of band, seals an initial MLS Welcome + PrivateMessage and
     a follow-up PrivateMessage, and submits both via HTTPS `POST /v1/messages`
     (`202 Accepted`, `Cache-Control: no-store`).
   - Live `OutboxRelayWorker` and `InboxDeliveryWorker` relay ciphertext-free
     7-UUID jobs across NATS JetStream and advance sender status to
     `INBOX_STORED` (`delivered: false`).
   - Bob paginates `GET /v1/inbox?limit=1` over HTTPS using the AES-256-GCM
     bound cursor, asserting exactly two pages with a non-empty continuation
     cursor on the first page. The drain helper enforces the page size, rejects
     repeated cursors and bounds the number of pages. Bob resolves and verifies
     Alice out of band and **decrypts both envelopes offline** directly from
     `GET /v1/inbox` (`submission.expires_at` and `payload.ciphertext`) using
     `ts-mls 1.6.4`. The test clients seal with six fractional UTC timestamp digits
     (`yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'`) to preserve the expiry AAD through
     PostgreSQL `timestamptz` storage and the inbox response.
   - Bob acknowledges both deliveries via HTTPS `POST /v1/deliveries/{id}/ack`
     (`200 OK`, `receipt_kind: "device_stored"`, idempotent duplicate replay)
     and Alice observes `DEVICE_ACKED` (`delivered: true`, `reason: "none"`) on
     `GET /v1/messages/{id}/status`.
   - Bob sends an MLS reply in the reverse direction (Tenant B -> Tenant A)
     through the complete Gateway -> outbox -> JetStream -> Workers ->
     `GET /v1/inbox` -> offline decrypt -> `POST /v1/deliveries/{id}/ack` ->
     `DEVICE_ACKED` (`delivered: true`) loop.
   - An unacknowledged short-TTL envelope first reaches `INBOX_STORED`, then
     is automatically swept to `EXPIRED`
     (`delivered: false`, `reason: "expired"`) by the live `ExpirySweepWorker`,
     and late device acknowledgment returns `409 Conflict`.
2. **Dual-container `SIGKILL` crash recovery
   (`TwoTenantMlsEndToEndRecoversCleanlyAcrossPostgresAndNatsSigkill`):**
   - Submits a real `ts-mls 1.6.4` envelope over HTTPS, relays the outbox event
     to NATS JetStream file storage, asserts sender `QUEUED` (`delivered: false`,
     `reason: "none"`), a `published` outbox row and zero inbox delivery rows
     before the crash, sends `SIGKILL` to **both** the
     PostgreSQL 18 and NATS JetStream containers, restarts both, boots fresh
     Gateway and `AMDN.Workers` hosts, and verifies recovery through
     `INBOX_STORED`, HTTPS `GET /v1/inbox`, offline `ts-mls 1.6.4` decryption,
     HTTPS `POST /v1/deliveries/{id}/ack`, and sender `DEVICE_ACKED`
     (`delivered: true`).
3. **Zero-plaintext audit across every provider boundary:**
   - Captures non-empty Gateway and Worker logs (including structured scopes
     and exceptions), inspects every retained message in the test's NATS
     JetStream stream (confirming
     strict 7-UUID `DeliveryBrokerJob` JSON only and observing every test
     envelope ID), and scans rows associated with the test envelopes in all seven
     `amdn_messaging` tables (`envelopes`, `delivery_events`, `outbox_events`,
     `message_commands`, `inbox_deliveries`, `processed_events`,
     `delivery_receipts`) plus all rows in the three `amdn_identity` audit
     tables for raw UTF-8, base64, base64url and hex encodings of every
     plaintext canary, asserting zero matches.

## Remaining work

See the [F3 plan](../plan/f3.md) for overall F3 status. Full enrollment and
messaging web UI, key-binding proof ceremonies, policy-mutation APIs, SignalR
hint channels, production MLS approval (`E01–E06`), contract gates (`A01–A07`),
Proposed [ADRs](../adr/README.md),
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
