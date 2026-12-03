# Contributing to AMDN

## Build and check

Use the SDK selected by global.json, Python 3.12 with venv support and GNU Make. `make setup` installs
versioned hooks and restores locked dependencies. `make verify` builds, runs the
bootstrap HTTP, OIDC authentication, hook, synthetic crypto and contract tests, verifies formatting, and checks
local Markdown file links. It does not certify F0's security or delivery gates.
It also runs the isolated [enrollment verifier experiment](experiments/Enrollment/README.md).
`make web-test` covers the dependency-free [browser enrollment module](clients/web/README.md)
and runs as part of `make verify`; no web package restore is needed.
For the expanded local [browser matrix](docs/security/browser-enrollment-qualification.md),
run `make web-browser-restore web-browser-test web-browser-native-test` using
Node from `.nvmrc`, Ubuntu 24.04 x86_64, installed Chrome, Firefox/geckodriver and
the existing Chromium sandbox helper. These heavier checks are separate from
`make verify`; no additional GitHub Actions matrix is introduced.

Run `make harness-test` separately before submission using the
[harness prerequisites](README.md#start-locally). See the
[harness guide](tests/Harness/README.md) for execution, evidence, cleanup recovery
and production-integration limitations. The harness requires Chrome (or CHROME_BIN)
for browser enrollment with disposable authenticators and a fixture-certificate pin.
Docker is not required by `make verify`, but the separate hosted harness job must pass.
For harness dependency changes regenerate its lock file with
`dotnet restore tests/Harness/AMDN.Harness.Tests.csproj --force-evaluate`.

Package changes must regenerate and commit packages.lock.json files with
`dotnet restore AMDN.sln --force-evaluate`; `make build` uses locked restore.

The [F1.2 persistence guide](docs/security/identity-persistence.md) describes explicit
migrations and separate database credentials. The
[F1.3 guide](docs/security/provisioning-owner-access.md) describes the opt-in HTTPS
services, actual API tests, operator grant administration and remaining integration
work. Never give migration or provisioning credentials to the owner Gateway.
The [device storage guide](docs/security/device-persistence.md) documents migration 003
and the [internal ceremony transaction boundary](docs/security/ceremony-transactions.md)
in migration 004. See the [verifier guide](docs/security/enrollment-verifier.md)
for the signed verifier/database cases run by the harness and their limits.
The [principal and execution-role guide](docs/security/enrollment-authority.md)
covers migration 005, administrator role bootstrap, isolated enrollment pools and
validated-principal tests. Rerun the reviewed roles.sql bootstrap before applying
005, 009 or 011; never install migration or executor membership in an application or worker login.
Migration 006 adds [audited enrollment administration](docs/security/enrollment-administration.md)
through trusted migration-owner SQL commands, with no application administration grants.
Migration 007 adds the [opt-in HTTP boundary](docs/security/enrollment-http.md),
its membership/grant preflight and locked public-option snapshots. Apply it before
enabling EnrollmentApi; the guarded pool requires all five execute-only entries.
Migration 008 adds the [messaging-key and address storage foundation](docs/security/messaging-key-persistence.md)
with forced RLS, atomic device-revocation key cascade and no application write privileges.
F2.2 adds pure-domain [envelope validation](docs/security/envelope-validation.md)
tested under `make verify`. Migration 009 adds
[encrypted message persistence and transactional outbox](docs/security/messaging-persistence.md),
and migration 010 adds the [opt-in messaging HTTP boundary](docs/security/messaging-http.md)
and its preflight function; apply all pending migrations through 012 (see
[applying migrations](docs/security/identity-persistence.md#applying-migrations))
before enabling MessagingApi or DeliveryWorkers (each guarded pool requires all
five execute-only entries), tested across `make verify` and
`make harness-test`.
PDF exports are ignored; retain source documents and do not commit generated PDFs.

The OIDC integration cases use loopback HTTP plus an ephemeral HTTPS issuer and
in-memory signing keys. They require no external provider, secret, certificate
installation or database. Read [authentication evidence](docs/security/oidc-authentication.md#evidence-and-remaining-gates)
for the boundary between token validation and pending production integration.

## Git and agent instructions

Use the Node version selected by .nvmrc. Run `make crypto-restore` before `make verify` and `make harness-test`;
`make crypto-browser` separately tests the synthetic exchange in Chrome.
Run `make contracts-restore` with Python 3.12 and venv support before `make verify`.
It installs hash-locked, wheel-only development validators into ignored .tools/contracts.
`make contracts-test` validates the proposed OpenAPI, examples and transition graph;
it is not a live API or tenant-isolation test. For a reviewed validator upgrade,
edit tests/Contracts/requirements.in and regenerate requirements.txt with
pip-tools 7.5.2 on Python 3.12:

```sh
pip-compile --generate-hashes --strip-extras --output-file tests/Contracts/requirements.txt tests/Contracts/requirements.in
```

Commit both files and validate through no-mistakes; do not bypass hash checks.
Ensure no-mistakes subprocesses can use the same Node version: its daemon resolves
the login-shell environment, which may differ from the calling terminal's PATH.
No global Node default or shell profile is changed by this repository.

Agent hooks that protect sensitive tool access are separate from Git hooks.
Read [agent safety](docs/security/agent-safety.md) to activate the Codex/Claude
controls and understand their limits. They are not automatically active in this
chat or in every no-mistakes subprocess.

Work on a feature branch. Read AGENTS.md; CLAUDE.md imports the same guidance.
Run `bash scripts/install-hooks.sh` in every new clone. Git does not automatically
activate hooks from a clone. The installer refuses to replace a different hooksPath.
The pre-commit hook checks staged whitespace and obvious private/local filenames;
it is not a comprehensive secret scanner. The pre-push hook permits only the
no-mistakes remote and refuses main/master. Hooks are convenience guardrails;
see [Repository administration](#repository-administration) for the current
GitHub enforcement limitation and required maintainer configuration.

## no-mistakes setup

Use no-mistakes v1.106.1 or a reviewed newer release from the
[upstream releases](https://github.com/kunchenguid/no-mistakes/releases).
Download the binary for your OS/architecture and verify its SHA-256 against the
release checksums before running it. Do not commit binaries, credentials or daemon
state. This checkout uses .tools/no-mistakes with an isolated .local/no-mistakes
state directory; another clone can use the same layout or its installed binary.

Authenticate GitHub CLI as Prakash-Capsitech before publication. A fresh clone
needs `origin` pointing to `https://github.com/Prakash-Capsitech/AMDN.git`.
Run the following from the repository root (use your absolute binary path if different):

```sh
export NM_HOME="$PWD/.local/no-mistakes"
export NO_MISTAKES_TELEMETRY=0
export PATH="$PWD/.tools:$PATH"
no-mistakes init --skip-user-skill
no-mistakes axi
# Commit the requested change on a feature branch, then:
no-mistakes axi run --intent 'Describe the user goal, constraints and deliberate choices'
```

Use a supported authenticated coding agent (this repo selects Codex). The config
on main owns executable gate commands. Review auto-fix is disabled; read findings
and use `axi respond --action fix --findings <ids>` for appropriate fixes. While a
run is active, let the pipeline own edits. Escalate product decisions to the user.
Stop driving the run at `checks-passed`: review and merge the PR separately.
Do not manually synthesize the PR attestation or bypass an unsuccessful gate.

The remote check verifies the pipeline declaration against the PR head and requires
completed review, test and document steps. As upstream documents, this declaration
is a contributor guardrail, not a cryptographically signed security boundary.

## Repository administration

The initial main commit bootstraps the repository and trusted gate configuration.
Subsequent work goes through PRs. Follow the
[review and merge procedure](docs/security/review-and-merge.md) for required
checks, merge authorization, current GitHub settings and enforcement limitations,
and protection requirements if an eligible plan becomes available.

Before publication on Linux x86_64, run `make security-tools` and `make security`.
The installer verifies pinned release archive SHA-256 hashes before extraction.
Gitleaks scans Git history (not uncommitted files or every binary format), with
findings redacted. If a secret is found, rotate it before remediation; never
disable the rule just to pass CI. actionlint validates the workflow files.
Scanner upgrades change both version and reviewed checksum in a normal PR.

The setup follows kunchenguid's [shared agent guidance](https://github.com/kunchenguid/dotfiles/blob/main/home/AGENTS.md),
[CLAUDE import](https://github.com/kunchenguid/no-mistakes/blob/v1.106.1/CLAUDE.md),
and [PR enforcement action](https://github.com/kunchenguid/no-mistakes/tree/v1.106.1/.github/actions/require-no-mistakes).
AMDN's versioned local hooks are a project-specific addition.
