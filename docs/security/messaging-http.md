# Opt-in message submission, status and directory HTTP (F2.4)

F2.4 connects Gateway's default-disabled `MessagingApi` HTTP surface
([MessagingHttp.cs](../../src/Gateway/MessagingHttp.cs)) to the F2.3 execute-only
[MessagingStore](../../src/Infrastructure/Messaging/MessagingStore.cs) and adds
embedded migration `010_messaging_http.sql` (`amdn_messaging.authorize_action`).
No worker delivery handler (`src/Workers`), client MLS adapter or production
encryption profile approval is enabled here.

## Routes, scopes and response contracts

All three routes are **not mapped** until `MessagingApi:Enabled` is explicitly
set to `true` with enabled OIDC authentication, a separate execute-only
`amdn_messaging_app` database connection and bounded budgets. When disabled,
they fall through to Gateway's unmapped `404` fallback.

| Route | Required scope & DB grant | Success response |
| --- | --- | --- |
| `POST /v1/messages?tenant_id={uuid}` | `message.send` + `Idempotency-Key` | `202 Accepted`, `Location: /v1/messages/{envelopeId}/status?tenant_id={tenantId}`, `Cache-Control: no-store`, OpenAPI `Accepted` JSON |
| `GET /v1/messages/{id}/status?tenant_id={uuid}` | `message.status` | `200 OK`, `Cache-Control: no-store`, OpenAPI `MessageStatus` JSON |
| `GET /v1/directory/{address}?tenant_id={uuid}` | `directory.resolve` | `200 OK`, `Cache-Control: no-store`, OpenAPI `DirectoryEntry` JSON |

- Every response (success and error) carries `Cache-Control: no-store`.
- Every error returns RFC 9457 `application/problem+json` via
  [IdentityProblem.cs](../../src/Identity/Authentication/IdentityProblem.cs)
  (`400`, `401` + `WWW-Authenticate`, `403`, `404`, `409`, `413`, `415`,
  `429` + `Retry-After: 60`, `503` + `Retry-After: 5`) without exposing SQL,
  tokens, ciphertext or internal exception text.
- `POST /v1/messages` rejects non-HTTPS (`400`), non-`application/json` or
  non-UTF-8 media types and any `Content-Encoding` (`415`), bodies exceeding
  256 KiB (`413`), and malformed/unapproved submissions (`400`/`413`) via F2.2
  [MessageSubmissionParser](../../src/Messaging/Envelopes/MessageSubmissionParser.cs).

## Configuration, budgets and preflight authority

`MessagingApi` uses `ErrorOnUnknownConfiguration = true` and `ValidateOnStart`:

- When `Enabled = false`: all other fields must remain empty/zero.
- When `Enabled = true`: requires `Authentication:Oidc:Enabled = true`, a valid
  PostgreSQL connection string with no startup `Options`, `MaximumPoolSize` in
  `1..20`, `RequestsPerMinute` in `1..10000`, `ActorRequestsPerMinute` and
  `TenantRequestsPerMinute` in `1..RequestsPerMinute`, and valid unique syntax
  for every entry in `AllowedEncryptionProfiles` (see
  [F3.4](inbox-and-ack-http.md) for optional `InboxCursorKey` and
  `InboxCursorRetentionSeconds` settings).
- **`AllowedEncryptionProfiles` defaults to `[]` (empty / fail-closed).** An
  explicit deployment opt-in is required before any profile can be resolved or
  submitted; production profiles remain blocked on E01–E06 / A04 review.
- `MessagingHttp.Transport` enforces the global budget before token validation,
  requires HTTPS, and enforces the per-actor budget from immutable
  `ValidatedAccessToken` evidence.
- Migration `010_messaging_http.sql` adds the execute-only preflight function
  `amdn_messaging.authorize_action(tenant, issuer, subject, action)` owned by
  `amdn_messaging_executor` (expanding [MessagingDatabase.cs](../../src/Infrastructure/Messaging/MessagingDatabase.cs)'s
  verified function allowlist from 3 to 4; [F3.3](delivery-ack-and-expiry.md)
  expands the allowlist to 5 and adds `inbox.read`/`delivery.ack`, and
  [F3.4](inbox-and-ack-http.md) expands it to 6 with `read_inbox` and maps
  `GET /v1/inbox` and `POST /v1/deliveries/{id}/ack`). Each handler runs preflight
  authorization **before** charging `TenantRequestsPerMinute` or buffering a
  256 KiB submission body, preventing cross-tenant callers from exhausting
  another tenant's budget. Every persistence call still reauthorizes atomically.

## Evidence and remaining work

- `make verify` runs [MessagingApiConfigurationTests.cs](../../tests/Integration/MessagingApiConfigurationTests.cs)
  covering startup rejection of missing OIDC, startup `Options`, out-of-range
  pool/budget settings, invalid/duplicate profiles, unknown keys, stray disabled
  settings, and valid fail-closed startup with `AllowedEncryptionProfiles: []`.
- `make harness-test` runs [MessagingHttpTests.cs](../../tests/Harness/MessagingHttpTests.cs)
  against real Gateway (`WebApplicationFactory<Program>`), disposable HTTPS OIDC
  tokens and PostgreSQL 18 covering:
  - default-disabled `404` fallback across all three routes;
  - fail-closed empty `AllowedEncryptionProfiles` (`404` directory, `400` submit,
    zero persisted rows);
  - two-tenant (`Tenant A` -> `Tenant B`) directory resolution, AEAD-sealed
    plaintext canary submission (`202` + `Location` + `no-store`), forged JWT
    claim / `X-Tenant-Id` rejection, exact-byte replay (`202`, single envelope
    and outbox row), modified-bytes and `client_message_id` `409` conflicts,
    following `Location` to `GET /v1/messages/{id}/status` (`200`), and
    same-tenant / cross-tenant `404` status isolation;
  - strict OpenAPI `Problem` conformance (`HttpProblemContract`) across `400`
    (non-HTTPS, bad query/path/key), `401`, `403` (scope separation and missing
    DB grants), `404` (foreign tenant and `receive_enabled = false` T13
    anti-enumeration), `409`, `413`, `415`, `429` (global, actor and tenant
    budgets plus proof that foreign probes do not charge a target tenant's
    budget), and `503` (unreachable database with zero leaked internals).

See [F2.5 candidate client crypto acceptance](f2-client-crypto-acceptance.md)
for the candidate `ts-mls 1.6.4` adapter and two-tenant exit-gate proof layered
over these routes, the [F3 plan](../plan/f3.md) for F3 delivery progress, and
the [F2 plan](../plan/f2.md) for remaining F2 work: key-binding ceremonies,
Proposed [ADRs](../adr/README.md), E01–E06, A01–A07,
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
