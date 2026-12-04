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

.PHONY: help
help:  ## Show this help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
