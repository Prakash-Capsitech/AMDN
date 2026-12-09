# Client candidate MLS integration and F2 exit-gate acceptance (F2.5)

F2.5 adds a candidate client-side MLS 1.0 adapter
([mls-adapter.mjs](../../clients/crypto/mls-adapter.mjs)) over the retained
pinned `ts-mls 1.6.4` / `@noble/curves 2.0.1` dependencies (without modifying
the F0 [spike.mjs](../../clients/crypto/spike.mjs) or lockfiles) and an
end-to-end two-tenant F2 exit-gate acceptance suite
([F2ExitGateAcceptanceTests.cs](../../tests/Harness/F2ExitGateAcceptanceTests.cs)).
`PRODUCTION_APPROVED` remains `false`; this slice establishes the F2 exit-gate
engineering evidence (**no plaintext in provider message storage, outbox, audit
or logs**) while keeping F0.3 E01–E06, F0.4 A01–A07, Proposed ADRs, key-binding
ceremonies, P01–P03 and N01/N02 explicitly open. Integrated worker delivery
acceptance is covered separately by [F3.5](f3-exit-gate-acceptance.md).

## Candidate adapter and out-of-band verification boundary

[mls-adapter.mjs](../../clients/crypto/mls-adapter.mjs) implements the
`amdn-mls-candidate/1` client profile (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`):

- **Server-parity key fingerprints (`computeKeyFingerprint`)**: computes the
  exact domain-separated SHA-256 digest used by PostgreSQL migration 008
  (`amdn_identity.preserve_identity_key`) and
  [MessagingKeyFingerprint.Compute](../../src/Identity/Devices/MessagingKeyMetadata.cs):
  `SHA-256("amdn-key-v1|" || tenant_id || "|" || user_id || "|" || device_id || "|" || profile || "|" || public_key_bytes)`.
- **Mandatory out-of-band pinning (`PeerTrustStore`)**:
  - First contact fails closed (`UnverifiedPeerError`) until the caller
    explicitly pins the peer's 64-character hex fingerprint out of band
    (`trustOutOfBand`). A provider `GET /v1/directory/{address}` response can
    never create or silently update a pin.
  - Any key substitution, cross-contact directory substitution (checked against
    caller-supplied `expectedAddress` in `verifyDirectoryEntry`) or peer
    device/key replacement fails closed (`PeerIdentityChangedError`) and
    refuses to seal or open messages until explicit out-of-band
    re-verification.
  - Existing MLS conversations cannot be carried across a peer device or key
    replacement (`PeerIdentityChangedError`), requiring a fresh conversation
    after out-of-band re-verification.
- **Candidate wire framing & metadata binding (`MlsCandidateClient`)**:
  - Private key material and MLS group state remain in private class fields and
    never cross the HTTP or database boundary. Per-conversation exclusivity
    rejects overlapping MLS operations on the same conversation.
  - Initial messages bundle `MLS Welcome` + `MLS PrivateMessage` (`AMDN1`
    header) and follow-ups carry `MLS PrivateMessage` (`AMDN2` header) within
    the 128 KiB ciphertext ceiling, binding `(profile, conversation_id,
    client_message_id, sender tenant/user/device IDs, recipient
    tenant/user/device/key IDs, expires_at)` as authenticated data (AAD). Final
    production wire framing, anti-rollback storage and key-binding ceremonies
    remain pending E01–E06 / A04 review.

## Evidence and remaining work

- `make verify` (`make crypto-test`) runs
  [mls-adapter.test.mjs](../../clients/crypto/mls-adapter.test.mjs) (7 Node
  scenarios alongside the 12 retained F0 spike scenarios) checking
  `PRODUCTION_APPROVED === false`, independent fingerprint oracle parity,
  first-contact `UnverifiedPeerError`, two-tenant seal/open/follow-up/reply with
  plaintext canary absence, provider key substitution, cross-contact directory
  substitution and device-replacement blocking (`PeerIdentityChangedError`),
  concurrent session exclusivity, ciphertext/AAD tamper rejection and canonical
  base64url validation.
- `make harness-test` runs
  [F2ExitGateAcceptanceTests.cs](../../tests/Harness/F2ExitGateAcceptanceTests.cs)
  with [f2-acceptance-probe.mjs](../../clients/crypto/f2-acceptance-probe.mjs)
  against real Gateway Kestrel HTTPS (`MessagingApi` enabled with
  `AllowedEncryptionProfiles: ["amdn-mls-candidate/1"]`), disposable HTTPS OIDC
  tokens and PostgreSQL 18 covering:
  - exact byte-for-byte parity between client `computeKeyFingerprint` and
    PostgreSQL's server-computed `amdn_identity.identity_key_records.key_fingerprint`;
  - real Gateway HTTPS `GET /v1/directory/{address}` resolution across Tenant A
    and Tenant B, first-contact blocking before OOB verification and rogue
    provider key-substitution rejection;
  - real `ts-mls 1.6.4` sealing, Gateway HTTPS `POST /v1/messages` (`202` +
    `Location` + `no-store`), exact-byte idempotent replay, `GET /v1/messages/{id}/status`
    (`ACCEPTED`, `v1`, `delivered: false`) and offline recipient decryption from
    stored PostgreSQL ciphertext (both initial and follow-up messages);
  - recipient device replacement (cascading key revocation via migration 008),
    stale `(device_id, key_id)` `409 Conflict` at Gateway, client
    `PeerIdentityChangedError` before OOB re-verification, refusal to reuse the
    pre-rotation session, and verified fresh-conversation decryption on the
    replacement device;
  - **F2 exit-gate verification**: zero occurrences of any plaintext canary
    (UTF-8, base64, base64url or hex) across `amdn_messaging.{envelopes,
    delivery_events, outbox_events, message_commands}`,
    `amdn_identity.{provisioning_audit, device_ceremony_audit,
    device_administration_audit}` and captured non-empty Gateway logs.

See the [F2 plan](../plan/f2.md) for overall F2 scope and the
[F3 plan](../plan/f3.md) for F3 delivery progress. Key-binding ceremonies,
production client key storage / anti-rollback (E01–E06), contract gates
A01–A07, Proposed [ADRs](../adr/README.md),
[P01–P03](../../tests/Harness/README.md#evidence-and-scope) and
[native checks N01/N02](agent-safety.md#pending-native-checks) remain open.
