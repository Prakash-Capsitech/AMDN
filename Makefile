.PHONY: setup restore build test lint format verify security-tools security crypto-restore crypto-test crypto-spike crypto-browser contracts-restore contracts-test harness-test enrollment-experiment web-test web-browser-restore web-browser-test web-browser-native-test

setup:
	bash scripts/install-hooks.sh
	dotnet restore AMDN.sln --locked-mode

restore:
	dotnet restore AMDN.sln --locked-mode

build: restore
	dotnet build AMDN.sln --no-restore --configuration Release

test: build
	dotnet test AMDN.sln --no-build --configuration Release
	python3 -m unittest discover -s tests/Repository -v
	$(MAKE) crypto-test
	$(MAKE) contracts-test
	$(MAKE) web-test
	dotnet run --project experiments/Enrollment/AMDN.EnrollmentExperiment.csproj --no-build --configuration Release

lint: restore
	dotnet format AMDN.sln --verify-no-changes --no-restore
	git diff --check
	python3 scripts/check-docs.py
	bash -n scripts/install-hooks.sh scripts/install-security-tools.sh .githooks/pre-commit .githooks/pre-push

format:
	dotnet format AMDN.sln

verify: test lint

security-tools:
	bash scripts/install-security-tools.sh

security:
	.tools/actionlint -shellcheck= -pyflakes=
	.tools/gitleaks git --redact --no-banner --log-opts=--all

crypto-restore:
	npm ci --prefix clients/crypto --ignore-scripts --no-fund --no-audit
	npm ls --all --prefix clients/crypto

crypto-test:
	npm test --prefix clients/crypto
	node --test clients/crypto/mls-adapter.test.mjs

crypto-spike:
	npm run spike --prefix clients/crypto

crypto-browser:
	python3 clients/crypto/browser-smoke.py

web-test:
	node --test clients/web/enrollment.test.mjs

web-browser-restore:
	npm ci --prefix clients/web --ignore-scripts --no-fund --no-audit
	python3 scripts/install-browser-test-tools.py

web-browser-test:
	node clients/web/browser-matrix.mjs

web-browser-native-test:
	python3 tests/Harness/browser-run.py

contracts-restore:
	python3 -m venv .tools/contracts
	.tools/contracts/bin/python -m pip install --require-hashes --only-binary=:all: -r tests/Contracts/requirements.txt

contracts-test:
	.tools/contracts/bin/python -m unittest discover -s tests/Contracts -v

harness-test:
	python3 tests/Harness/run.py

enrollment-experiment: build
	dotnet run --project experiments/Enrollment/AMDN.EnrollmentExperiment.csproj --no-build --configuration Release
