# Isolation

The [F0.5 harness](../Harness/README.md) exercises forced PostgreSQL RLS with a
non-owner/non-BYPASSRLS fixture login, two tenants and four users, same-connection
pool reuse after commit/rollback/error, missing context and forged job bindings.
Run `make harness-test`.

F1.2 additionally exercises the actual identity migrations, restricted runtime and
provisioning roles, size-one application pool, lifecycle denial and a real JWT
HTTP probe connected to the membership store. See the
[persistence evidence](../../docs/security/identity-persistence.md).

F1.3 adds actual HTTPS owner/provisioning APIs with scopes, current grants,
explicit membership selection and quota/audit tests. F1.5 adds
[integrated cross-tenant authorization acceptance](../../docs/security/authorization-acceptance.md)
across Provisioning, Gateway owner-read, Gateway enrollment/revocation, runtime
metadata stores, separate OIDC issuers, roles and size-one pools for two tenants
and multiple users, including current membership, grant and device revocation.
P01/P02 remain pending for worker/broker delivery authorization, routing and
production deployment. F0 approvals and native N01/N02
remain separately pending in [agent safety](../../docs/security/agent-safety.md).
