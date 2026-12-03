# Envelopes

Strict F2.2 [envelope validation and immutable ciphertext metadata](../../../docs/security/envelope-validation.md),
F2.3 `DirectoryEntryProjection` ([message persistence](../../../docs/security/messaging-persistence.md))
and F3.3 `DeliveryReceiptProjection` ([device ack and expiry](../../../docs/security/delivery-ack-and-expiry.md)),
exposed through default-disabled F2.4 [Gateway messaging HTTP routes](../../../docs/security/messaging-http.md)
(inbox/ack routes remain pending F3.4).
See [F2.5 candidate client crypto acceptance](../../../docs/security/f2-client-crypto-acceptance.md)
for the candidate `ts-mls 1.6.4` adapter; production cryptographic profile approval remains pending F0 E01–E06.
