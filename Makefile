# Makefile — entry points for maintainers.
# The package is built through Python packaging.
#
# Run `make help` for an overview.

.DEFAULT_GOAL := help

# ─────────────────────────────────────────────────────────────────────────────
# Install the appsec-verifier command from GitHub
#
# Replaces the pipx installation with the latest state of a GitHub branch.
# Afterwards, `appsec-verifier update` follows the branch installed last.
# These targets do not install this checkout or its uncommitted changes.
# ─────────────────────────────────────────────────────────────────────────────

.PHONY: install
install:  ## Install the latest release (main) from GitHub with pipx; appsec-verifier update then follows main
	@pipx install --force --python python3.12 git+https://github.com/appsec-foundry/appsec-verifier.git@main

# Enable once the dev branch exists.
# .PHONY: install-dev
# install-dev:  ## Install the latest dev branch from GitHub with pipx; appsec-verifier update then follows dev
# 	@pipx install --force --python python3.12 git+https://github.com/appsec-foundry/appsec-verifier.git@dev

# ─────────────────────────────────────────────────────────────────────────────
# Model probe
#
# Replays recorded model calls from e2e/model-probe/calls.json against other
# models and prints a verdict per model (see e2e/model_probe.py). The corpus is
# extended with the failed-findings.json of further runs.
# ─────────────────────────────────────────────────────────────────────────────

PROBE_CORPUS ?= e2e/model-probe/calls.json
SAMPLE ?= 10
MAX_USD ?= 3
REPEAT ?= 1
# Always tested, as reference: the Verifier's default model and its fallback.
BASE_MODELS := claude-sonnet-5-5,claude-sonnet-5

.PHONY: model-probe
model-probe:  ## Test Sonnet 5.5, Sonnet 5 and any MODELS=gpt-sol,copilot-cli:kimi-k3 on the corpus [SAMPLE=10] [MAX_USD=3] [REPEAT=1]
	@python3 e2e/model_probe.py $(PROBE_CORPUS) --models "$(BASE_MODELS),$(MODELS)" --sample $(SAMPLE) \
		--max-usd $(MAX_USD) --repeat $(REPEAT) $(PROBE_ARGS) --yes

# Copilot models; which ones a Copilot plan offers varies, one it does not offer is reported as not tested.
COPILOT_MODELS ?= copilot-cli:claude-sonnet-5.5,copilot-cli:claude-sonnet-5,copilot-cli:gpt-6-luna,copilot-cli:gpt-5.3-codex,copilot-cli:kimi-k3

.PHONY: model-probe-copilot
model-probe-copilot:  ## As model-probe, plus the Copilot models in COPILOT_MODELS
	@$(MAKE) --no-print-directory model-probe MODELS="$(COPILOT_MODELS),$(MODELS)"

.PHONY: model-probe-add
model-probe-add:  ## Add a run's calls to the corpus: RUN=path/to/failed-findings.json
	@test -n "$(RUN)" || { echo "usage: make model-probe-add RUN=path/to/failed-findings.json"; exit 2; }
	@python3 e2e/model_probe.py "$(RUN)" --merge-into $(PROBE_CORPUS)

.PHONY: help
help:  ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
