# Outbox

Envelope and ciphertext-free outbox writes commit atomically in
[migration 009](../../../docs/security/messaging-persistence.md); opt-in
[outbox relay and JetStream delivery workers](../../../docs/security/delivery-workers.md)
in `src/Workers` publish UUID-only jobs and tolerate duplicates.
