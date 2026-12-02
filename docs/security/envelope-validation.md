# Envelope validation and messaging contracts (F2.2)

F2.2 implements strict domain-level parsing and validation for
`SubmitMessage` payloads plus immutable envelope/status projections under
[src/Messaging/Envelopes](../../src/Messaging/Envelopes/README.md).
No database persistence, outbox write, Gateway `/v1/messages` route or client
cryptography adapter is enabled in this slice.

## Policy and fail-closed profile allowlist

[EnvelopePolicy.cs](../../src/Messaging/Envelopes/EnvelopePolicy.cs) defines
`EnvelopeValidationPolicy`:

- `EnvelopeValidationPolicy.DefaultFailClosed` has an **empty**
  `AllowedEncryptionProfiles` set so every submission fails closed
  (`UnapprovedEncryptionProfile`, HTTP `400`) until a deployment or disposable
  test explicitly configures an allowed profile.
- Every configured profile must satisfy canonical versioned syntax
  (`\A[a-z][a-z0-9-]{0,58}/[1-9][0-9]{0,3}\z`, 3–64 ASCII bytes, the
  intersection of [openapi.json](../protocols/openapi.json) and
  [migration 008](messaging-key-persistence.md)) with no duplicates.
- Fixed contract ceilings apply to every policy: body `<= 262,144` bytes (256 KiB),
  decoded ciphertext `<= 131,072` bytes (128 KiB, at most 174,763 canonical
  unpadded base64url characters) and expiry horizon `<= 24` hours.

## Strict validation rules

[MessageSubmissionParser.cs](../../src/Messaging/Envelopes/MessageSubmissionParser.cs)
validates exact UTF-8 request bytes and returns only a fixed
`EnvelopeValidationError` code (never echoing ciphertext, addresses or raw
JSON):

- **Bounds (`413`):** rejects raw bodies exceeding `ContractMaximumBodyBytes` before
  JSON parsing and rejects encoded/decoded ciphertext exceeding
  `ContractMaximumCiphertextBytes` before allocating oversized decode buffers.
- **Encoding & JSON (`400`):** rejects empty bodies, invalid UTF-8, UTF-8 BOMs,
  unpaired Unicode surrogate escapes in property names or string values,
  trailing commas, comments, nesting depth over 8, non-object roots, duplicate
  keys (including `\uXXXX` Unicode-escaped duplicates at any depth), missing
  required fields, wrong JSON value types and any unknown field (including
  forged `sender`, `tenant_id`, `user_id`, `envelope_id`, `plaintext` or
  `private_key`).
- **Canonical fields (`400`):** requires `version == "amdn-envelope/1"`,
  `content_type == "application/octet-stream"`, canonical lowercase non-empty
  UUIDs (`client_message_id`, `conversation_id`, `expected_device_id`,
  `expected_key_id`), canonical lowercase ASCII recipient addresses rejecting
  `..` and numeric/hex terminal DNS labels, strict UTC RFC 3339 `Z`
  timestamps (`created_at`, `expires_at`), and canonical unpadded base64url
  ciphertext verified by round-trip re-encoding (rejecting padding, `+`/`/`,
  length `% 4 == 1`, empty bytes and non-zero trailing bits).
- **Expiry & digests:** requires `expires_at > admissionTime` and
  `expires_at <= admissionTime + ContractMaximumExpiryHorizon` (`InvalidExpiry`),
  computes `CiphertextSha256` and exact-byte idempotency
  `RequestDigest = SHA256("message.send\n" || bodyBytes)`.
- **Domain projections:** [EnvelopeModels.cs](../../src/Messaging/Envelopes/EnvelopeModels.cs)
  models server-derived `EnvelopeSender`, `AcceptedEnvelope` (`ACCEPTED`), and
  `MessageStatusProjection`, enforcing OpenAPI `allOf` invariants so
  `delivered` is `true` only for `DEVICE_ACKED` (never `INBOX_STORED`).

## Evidence and remaining work

- `make verify` runs [EnvelopeValidationTests.cs](../../tests/Integration/EnvelopeValidationTests.cs)
  covering the contract example under default fail-closed vs opt-in policies,
  maximum 128 KiB ciphertext round-trip, `413` body/ciphertext bounds, encoding
  and BOM rejection, Unicode-unescaping failures, comments, trailing commas,
  excessive JSON depth, exact-byte digests across whitespace changes,
  forged/plaintext/duplicate/escaped-duplicate rejection,
  canonical UUID/address/timestamp/base64url checks, expiry boundaries and
  `MessageStatusProjection` invariants.
- This slice does not persist envelopes or outbox events ([F2.3](messaging-persistence.md)), expose HTTP
  messaging/directory routes ([F2.4](messaging-http.md)), integrate client `ts-mls` encryption or
  peer fingerprint verification ([F2.5](f2-client-crypto-acceptance.md)), or close Proposed [ADRs](../adr/README.md),
  E01–E06, A01–A07, [P01–P03](../../tests/Harness/README.md#evidence-and-scope)
  or [native checks N01/N02](agent-safety.md#pending-native-checks).
