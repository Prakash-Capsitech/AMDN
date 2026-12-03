# Messaging

Encrypted envelope validation, persistence, durable delivery and receipts.
[Envelopes](Envelopes/README.md) implements F2.2 pure-domain
[envelope validation](../../docs/security/envelope-validation.md) and
`DirectoryEntryProjection`; F2.3 adds
[encrypted message persistence and transactional outbox](../../docs/security/messaging-persistence.md)
under `src/Infrastructure/Messaging`, and F2.4 adds default-disabled
[Gateway messaging HTTP routes](../../docs/security/messaging-http.md) in
`src/Gateway/MessagingHttp.cs`. See
[F2.5 candidate client crypto acceptance](../../docs/security/f2-client-crypto-acceptance.md)
for the candidate `ts-mls 1.6.4` adapter, and
[F3.1 delivery storage](../../docs/security/delivery-storage.md) for migration
011, `DeliveryDatabase` and `DeliveryStore`, and
[F3.2 delivery workers](../../docs/security/delivery-workers.md) for the opt-in
`src/Workers` outbox relay and JetStream consumer, and
[F3.3 device ack and expiry](../../docs/security/delivery-ack-and-expiry.md)
for migration 012 locked acknowledgments, `DeliveryReceiptProjection` and
`ExpirySweepWorker`, and
[F3.4 inbox and ack HTTP](../../docs/security/inbox-and-ack-http.md) for
migration 013 committed-visibility pagination, `InboxCursorCodec`,
`DeviceAckParser` and default-disabled Gateway `GET /v1/inbox` and
`POST /v1/deliveries/{id}/ack` routes, and
[F3.5 exit-gate acceptance](../../docs/security/f3-exit-gate-acceptance.md) for
end-to-end two-tenant `ts-mls 1.6.4`, Gateway, Workers, `SIGKILL` recovery and
zero-plaintext verification. Production crypto approval and deployment remain
pending boundaries (see the
[F2 plan](../../docs/plan/f2.md) and [F3 plan](../../docs/plan/f3.md)).
