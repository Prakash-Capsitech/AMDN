# Envelopes

Strict F2.2 [envelope validation and immutable ciphertext metadata](../../../docs/security/envelope-validation.md),
F2.3 `DirectoryEntryProjection` ([message persistence](../../../docs/security/messaging-persistence.md)),
F3.3 `DeliveryReceiptProjection` ([device ack and expiry](../../../docs/security/delivery-ack-and-expiry.md))
and F3.4 `InboxCursorCodec`, `DeviceAckParser` and inbox/ack projections
([inbox and ack HTTP](../../../docs/security/inbox-and-ack-http.md)),
exposed through default-disabled [Gateway messaging HTTP routes](../../../docs/security/messaging-http.md).
See [F2.5 candidate client crypto acceptance](../../../docs/security/f2-client-crypto-acceptance.md)
for the candidate `ts-mls 1.6.4` adapter; production cryptographic profile approval remains pending F0 E01–E06.
