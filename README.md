# AMDN

AMDN is an Agentic Message Delivery Network: each user has a logical personal
postman that delivers sealed messages through shared provider infrastructure.
The foundation must work without AI models.

This repository starts **F0 architecture and feasibility**. It contains proposed
ADRs, module boundaries, a buildable .NET backend scaffold, repository checks,
and a no-mistakes contribution workflow. F1 adds
[provider-neutral JWT access-token authentication](docs/security/oidc-authentication.md).
[Identity persistence](docs/security/identity-persistence.md) adds tenant membership,
personal postmen, migrations and scoped PostgreSQL reads. [F1.3](docs/security/provisioning-owner-access.md) adds separate, opt-in provisioning
and owner-read APIs with scopes, grants, quotas, replay and audit. F1.4 begins with
an [E02 review and step-up prerequisite](docs/security/device-enrollment-review.md),
a [WebAuthn credential design](docs/security/enrollment-credential-design.md) and
an isolated [verifier experiment](experiments/Enrollment/README.md), plus
[staged enrollment/revocation contracts](docs/protocols/device-enrollment.md) and
[device persistence foundations](docs/security/device-persistence.md).
[Internal ceremony transactions](docs/security/ceremony-transactions.md) add durable
challenge/attempt/replay handling. The isolated [verifier bridge](docs/security/enrollment-verifier.md)
connects signed WebAuthn proofs to those transactions.
[Validated-principal and execution-role integration](docs/security/enrollment-authority.md)
adds OIDC mapping and scoped execute-only database access.
[Audited enrollment administration](docs/security/enrollment-administration.md)
adds explicit migration-owner SQL commands for configuration and management grants.
[Opt-in enrollment HTTP](docs/security/enrollment-http.md) connects the six staged
commands to Gateway, disabled by default and exercised with synthetic signed proofs.
[Browser enrollment adapter](clients/web/README.md) adds bounded WebAuthn options,
proof projection and explicit retry, with a [local browser matrix](docs/security/browser-enrollment-qualification.md)
and native virtual-authenticator harness. F1.5 adds
[integrated authorization acceptance](docs/security/authorization-acceptance.md)
across Provisioning, Gateway owner-read and enrollment/revocation, runtime
metadata stores, roles and size-one pools for two tenants and multiple users. F2.1 begins with the
[messaging-key and address storage foundation](docs/security/messaging-key-persistence.md)
(migration 008 and scoped runtime reads, with no application write privileges),
and F2.2 adds [envelope validation and messaging domain contracts](docs/security/envelope-validation.md)
with a fail-closed encryption-profile allowlist. F2.3 adds
[encrypted message persistence and transactional outbox](docs/security/messaging-persistence.md)
(migration 009, execute-only `amdn_messaging_app`/`amdn_messaging_executor` roles,
forced RLS and `MessagingStore`), and F2.4 adds
[opt-in message submission, status and directory HTTP](docs/security/messaging-http.md)
(default-disabled Gateway routes `POST /v1/messages`, `GET /v1/messages/{id}/status`
and `GET /v1/directory/{address}` with migration 010 preflight, explicit
fail-closed profile allowlist and global/actor/tenant budgets). F2.5 adds the
[candidate `ts-mls 1.6.4` client adapter and F2 exit-gate acceptance](docs/security/f2-client-crypto-acceptance.md)
with mandatory out-of-band fingerprint verification on first contact and device/key
replacement, proving zero plaintext in provider storage, outbox, audit or logs
across two tenants (`productionApproved = false`; E01–E06 remain open). F3.1 adds the
[durable delivery storage and worker execution boundary](docs/security/delivery-storage.md)
(migration 011: `inbox_deliveries`, `processed_events`, `delivery_receipts`,
execute-only `amdn_delivery_worker`/`amdn_delivery_executor` roles,
`DeliveryDatabase.Pool` and `DeliveryStore`), and F3.2 adds
[opt-in outbox relay and JetStream delivery workers](docs/security/delivery-workers.md)
in `src/Workers` (disabled by default; ciphertext-free JetStream jobs and
idempotent inbox delivery). F3.3 adds
[device acknowledgment, post-lock expiry races and the opt-in expiry sweep worker](docs/security/delivery-ack-and-expiry.md)
(migration 012: `amdn_messaging.acknowledge_delivery`, `amdn_delivery.expire_due_deliveries`,
`DeliveryReceiptProjection` and `ExpirySweepWorker`), and F3.4 adds
[opt-in inbox and device acknowledgment HTTP](docs/security/inbox-and-ack-http.md)
(migration 013 committed-visibility pagination, AES-256-GCM bound cursors with
`410 cursor_expired`, and default-disabled Gateway routes `GET /v1/inbox` and
`POST /v1/deliveries/{id}/ack`). F3.5 adds
[two-tenant F3 exit-gate acceptance](docs/security/f3-exit-gate-acceptance.md)
combining `ts-mls 1.6.4`, Gateway HTTPS, opt-in `AMDN.Workers`, PostgreSQL/NATS
`SIGKILL` recovery and zero-plaintext audits across storage, JetStream, Gateway
and Worker logs.
Full enrollment UI, key-binding ceremonies, policy-mutation APIs, SignalR hints, production encryption, a complete web application and
production deployment are not implemented.
The isolated synthetic [MLS experiment](clients/crypto/README.md) (`spike.mjs`) runs in Node and
Chrome alongside the F2.5 candidate client adapter (`mls-adapter.mjs`); neither is approved for production encryption. The separate
[F0.5 harness](tests/Harness/README.md) exercises real PostgreSQL and JetStream
with synthetic identities, forced RLS, connection reuse and process crashes.
The delivery model remains a fixture baseline; see the harness guide for application
API coverage and pending production integration checks.

## Start locally

Prerequisites: the .NET SDK selected by global.json, Node from .nvmrc, Python 3.12 with venv support,
Git and GNU Make. Chrome is needed for the separate browser smoke check and the
enrollment browser case in `make harness-test`; CHROME_BIN can select its executable.
GitHub CLI and no-mistakes are needed to submit changes, not to build.
The separate required CI harness uses Linux, local Docker Engine and the Docker
Compose plugin (`docker compose`);
run `make harness-test` to reproduce it. It fails if those prerequisites are absent.

```sh
make setup
make crypto-restore
make contracts-restore
make verify
dotnet run --project src/Gateway --no-launch-profile --urls http://127.0.0.1:5080
# In another terminal:
curl --fail http://127.0.0.1:5080/health/live
```

OIDC validation is disabled until explicitly configured; see the
[configuration and supported token profile](docs/security/oidc-authentication.md#configuration).
With `IdentityApi` explicitly configured, Gateway exposes an owner-only postman
read. The separate `src/Provisioning` service provides operator-only tenant and
membership provisioning. Both API surfaces are disabled by default; see the
[F1.3 configuration guide](docs/security/provisioning-owner-access.md#configuration-and-administration).
The separate [enrollment configuration](docs/security/enrollment-http.md) enables
device credential enrollment/replacement/revocation with its own execution pool,
and [MessagingApi configuration](docs/security/messaging-http.md) enables the
opt-in message submission, status, directory, [inbox and device acknowledgment](docs/security/inbox-and-ack-http.md)
routes with an empty fail-closed encryption-profile allowlist by default.

The health response is process liveness only; it does not certify delivery readiness.
The separate worker host can be started with `dotnet run --project src/Workers`.
Its [delivery workers](docs/security/delivery-workers.md) remain disabled until explicitly configured.

## Repository map

| Path | Responsibility |
| --- | --- |
| src/Gateway | ASP.NET Core entry point and future SignalR connections |
| src/Identity | Tenant identity and policy boundary |
| src/Enrollment | WebAuthn verifier, transaction bridge and opt-in enrollment HTTP |
| src/Postman | Domain, runtime and delegated authorization |
| src/Messaging | Envelopes, delivery, receipts and transactional outbox |
| src/Infrastructure | Database, broker and telemetry adapters |
| src/Contracts | Shared reviewed contracts |
| src/Provisioning | Separate operator-only provisioning service and credential boundary |
| src/Workers | Separate delivery and outbox process host |
| clients/web and clients/crypto | Browser enrollment adapter, isolated MLS experiment and F2.5 candidate client adapter |
| tests | Integration, unit, isolation, reliability, performance and hook checks |
| deploy | Future local integration and deployment manifests |
| docs | Architecture, decisions, security, protocols and F0 acceptance |

Start with the [ADR register](docs/adr/README.md),
[architecture](docs/architecture/overview.md), [F0 backlog](docs/plan/f0.md), [F1 implementation slices](docs/plan/f1.md), [F2 implementation slices](docs/plan/f2.md) and [F3 implementation slices](docs/plan/f3.md).
The [F0.4 contract draft](docs/protocols/README.md) adds identity, authorization,
OpenAPI and delivery-state proposals with executable consistency checks. It does
not expose new Gateway endpoints or close the architecture/crypto review gates.
The original [implementation plan](AMDN_Foundation_Phase_Implementation_Plan.docx)
is retained unchanged. [Source mapping](docs/plan/source-map.md) distinguishes
blueprint decisions from repository setup choices.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for feature branches, no-mistakes,
local hooks, CI checks and the current GitHub enforcement limitation.
For agent hooks and restricted file access, start with
[agent safety](docs/security/agent-safety.md). Review the
[threat model](docs/security/threat-model.md) and
[encryption feasibility evidence](docs/security/encryption-feasibility.md) before
fixing domain and wire contracts.

## License

AMDN is released under the [MIT License](LICENSE). Third-party dependencies keep
their own licenses; see [THIRD_PARTY_NOTICES.md](clients/crypto/THIRD_PARTY_NOTICES.md)
for the client crypto experiment. The MIT license does not imply that any
component is approved for production encryption.
