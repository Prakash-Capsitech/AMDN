# Outbox

Envelope and ciphertext-free outbox writes commit atomically in
[migration 009](../../../docs/security/messaging-persistence.md); worker relay
publication (`src/Workers`) tolerating duplicates remains pending.
