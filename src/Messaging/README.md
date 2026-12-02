# Messaging

Encrypted envelope validation, persistence, durable delivery and receipts.
[Envelopes](Envelopes/README.md) implements F2.2 pure-domain
[envelope validation](../../docs/security/envelope-validation.md) and
`DirectoryEntryProjection`; F2.3 adds
[encrypted message persistence and transactional outbox](../../docs/security/messaging-persistence.md)
under `src/Infrastructure/Messaging`, and F2.4 adds default-disabled
[Gateway messaging HTTP routes](../../docs/security/messaging-http.md) in
`src/Gateway/MessagingHttp.cs`. Client MLS integration, `Delivery`, outbox
relay publication and `Receipts` remain pending boundaries (see the
[F2 plan](../../docs/plan/f2.md)).
