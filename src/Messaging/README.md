# Messaging

Encrypted envelope validation, persistence, durable delivery and receipts.
[Envelopes](Envelopes/README.md) implements F2.2 pure-domain
[envelope validation](../../docs/security/envelope-validation.md) and
`DirectoryEntryProjection`; F2.3 adds
[encrypted message persistence and transactional outbox](../../docs/security/messaging-persistence.md)
under `src/Infrastructure/Messaging`. HTTP messaging routes, `Delivery`, outbox
relay publication and `Receipts` remain pending boundaries (see the
[F2 plan](../../docs/plan/f2.md)).
