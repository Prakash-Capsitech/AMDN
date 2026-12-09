# Opt-in inbox and device acknowledgment HTTP (F3.4)

F3.4 adds committed-visibility inbox pagination and opt-in Gateway HTTPS routes
for `GET /v1/inbox` and `POST /v1/deliveries/{id}/ack` across migration
[013_inbox_http.sql](../../src/Infrastructure/Identity/Migrations/013_inbox_http.sql),
[InboxCursorCodec.cs](../../src/Messaging/Envelopes/InboxCursorCodec.cs),
[DeviceAckParser.cs](../../src/Messaging/Envelopes/DeviceAckParser.cs),
[MessagingDatabase.cs](../../src/Infrastructure/Messaging/MessagingDatabase.cs),
[MessagingStore.cs](../../src/Infrastructure/Messaging/MessagingStore.cs),
[IdentityProblem.cs](../../src/Identity/Authentication/IdentityProblem.cs) and
[MessagingHttp.cs](../../src/Gateway/MessagingHttp.cs). Applied migrations
`001`–`012` remain byte-for-byte unchanged. Both routes stay **disabled by
default** until `MessagingApi:Enabled` is explicitly set to `true`.

## Committed-visibility pagination and bound AEAD cursors

- Migration `013_inbox_http.sql` adds `amdn_messaging.inbox_visibility_seq`
  (revoked from `PUBLIC` and all non-owner roles), an immutable `visibility_seq`
  column on `amdn_messaging.inbox_deliveries` indexed by
  `inbox_device_visibility(tenant_id, recipient_user_id, recipient_device_id, visibility_seq ASC, delivery_id ASC)`,
  and `SECURITY DEFINER` trigger `a_inbox_visibility`
  (`assign_and_preserve_inbox_visibility()`).
- On every `INSERT` into `inbox_deliveries`, `a_inbox_visibility` acquires a
  per-device transaction advisory lock (`pg_advisory_xact_lock` keyed on
  `(tenant_id, recipient_device_id)`) **before** allocating `visibility_seq`
  from `inbox_visibility_seq`, holding the lock until commit. An earlier-started
  transaction for the same device that commits later always receives a strictly
  higher `visibility_seq`, preventing paginated inbox reads from silently
  skipping concurrent commits.
- Execute-only `amdn_messaging.read_inbox` (owned by `amdn_messaging_executor`,
  expanding [MessagingDatabase.Pool](../../src/Infrastructure/Messaging/MessagingDatabase.cs)
  to its exact 6-function allowlist) verifies active membership/postman,
  `inbox.read` grant, and the caller's current `credential_active` device and
  active messaging key (`lock_sender_key`), checks cursor `(user_id, device_id)`
  binding before server-time retention expiry (`410 cursor_expired`), and
  returns retained `DEVICE_ACKED` plus strictly unexpired `INBOX_STORED` items
  for that device in `(visibility_seq, delivery_id)` B-tree Index Cond order.
- [InboxCursorCodec.cs](../../src/Messaging/Envelopes/InboxCursorCodec.cs)
  encodes cursors with **AES-256-GCM** using tenant-bound AAD
  (`amdn-inbox-cursor/1|<tenant_id>`) into canonical unpadded base64url (156
  characters, within OpenAPI `maxLength: 1024`). Tampered, truncated, wrong-key
  or cross-tenant cursors fail authentication with `400 invalid_request` before
  any database read; cross-user or post-device-replacement cursors fail `400`
  inside `read_inbox`; expired cursors return RFC 9457 `410` with
  `code: "cursor_expired"`.
- Optional `MessagingApi:InboxCursorKey` accepts a canonical 32-byte base64url
  key (when omitted and `Enabled = true`, Gateway generates a fresh 256-bit
  CSPRNG key per runtime and zeroes it on disposal); optional
  `MessagingApi:InboxCursorRetentionSeconds` accepts `1..86400` (`0` defaults to
  `900` seconds when enabled; both must stay empty/zero when disabled).

## Routes, scopes and response contracts

| Route | Required scope & DB grant | Success response |
| --- | --- | --- |
| `GET /v1/inbox?tenant_id={uuid}[&limit=1..100][&cursor={opaque}]` | `inbox.read` | `200 OK`, `Cache-Control: no-store`, OpenAPI `InboxPage` JSON (`items` + `next_cursor`) |
| `POST /v1/deliveries/{id}/ack?tenant_id={uuid}` | `delivery.ack` | `200 OK`, `Cache-Control: no-store`, OpenAPI `Receipt` JSON (`receipt_kind: "device_stored"`) |

- Both routes share `MessagingHttp.Transport` (`Cache-Control: no-store`,
  global budget -> HTTPS -> actor budget), run `amdn_messaging.authorize_action`
  preflight **before** charging `TenantRequestsPerMinute` or buffering request
  bodies, and return RFC 9457 `application/problem+json` on every error
  (`400`, `401`, `403`, `404`, `409`, `410 cursor_expired`, `413`, `415`,
  `429`, `503`).
- `POST /v1/deliveries/{id}/ack` enforces `application/json` UTF-8 with no
  `Content-Encoding` (`415`), a 4096-byte body cap (`413`) and strict closed
  JSON validation via
  [DeviceAckParser.cs](../../src/Messaging/Envelopes/DeviceAckParser.cs).

## Evidence and remaining work

- `make verify` runs [MessagingApiConfigurationTests.cs](../../tests/Integration/MessagingApiConfigurationTests.cs)
  covering `InboxCursorKey` and `InboxCursorRetentionSeconds` startup validation,
  `InboxCursorCodec` AEAD tampering/AAD-binding tests and `DeviceAckParser`
  strict schema tests.
- `make harness-test` runs [InboxAndAckHttpTests.cs](../../tests/Harness/InboxAndAckHttpTests.cs)
  against real Gateway (`WebApplicationFactory<Program>`), disposable HTTPS OIDC
  tokens and PostgreSQL 18 covering:
  - default-disabled `404` fallback on both routes;
  - two-tenant paginated `GET /v1/inbox` (`limit` + `next_cursor`), AEAD
    decryption of returned ciphertexts, idempotent `POST /v1/deliveries/{id}/ack`
    (`200 Receipt`) and sender `GET /v1/messages/{id}/status` (`DEVICE_ACKED`,
    `delivered: true`);
  - tampered, cross-tenant, cross-user and post-device-replacement cursor
    rejection (`400`), cursor expiry (`410 cursor_expired` validated against
    OpenAPI `Error410`), exclusion of expired non-acked deliveries from new
    fetches and `409` on expired ack;
  - real concurrent-commit pagination proof ensuring an earlier-started
    in-flight delivery that commits after Page 1 is returned on a later page
    without skipping;
  - HTTPS enforcement, scopes/grants, strict query/path/media/body bounds,
    preflight-protected tenant `429` budgets and `inbox_visibility_seq`
    immutability/privilege isolation.

See [F3.5 exit-gate acceptance](f3-exit-gate-acceptance.md) for the end-to-end
two-tenant `ts-mls 1.6.4` + Gateway + Workers + `SIGKILL` recovery proof, and
the [F3 plan](../plan/f3.md) for overall F3 status. Key-binding ceremonies,
Proposed [ADRs](../adr/README.md), E01–E06, A01–A07,
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
