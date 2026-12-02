# Build of the GLPI plugin oidcsso -> tar.gz archive versioned from git tags.
#
#   make              show this help
#   make version      show the version derived from git
#   make package      build dist/oidcsso-<version>.tar.gz (+ .sha256), CHANGELOG.md and LICENSE included
#   make tag VERSION=1.2.3  update CHANGELOG.md from the Conventional Commits, commit it and tag v1.2.3
#   make clean        remove build/ and dist/
#   make locales      regenerate plugin/locales/oidcsso.pot and compile the .po files to .mo
#   make test         run PHPUnit in the glpi container (PHPUNIT=path of the phar or of vendor/bin/phpunit)
#   make tools        install the quality tools in tools/vendor (Docker, Composer image)
#   make quality      PHP-CS-Fixer, Rector, PHPStan (GLPI 11 and 12) and twigcs, check only
#   make cs-fix       apply PHP-CS-Fixer;  make rector-fix: apply Rector
#
# Version: taken from `git describe --tags` ("v" prefix removed).
#   tag v1.2.3 on HEAD        -> 1.2.3
#   3 commits after v1.2.3    -> 1.2.3-3
#   no tag                    -> dev
# A version can be forced: make package VERSION=1.2.3

PLUGIN_KEY   := oidcsso
PLUGIN_DIR   := plugin
VERSION_FILE := setup.php
BUILD_DIR    := build
DIST_DIR     := dist

# Items of the plugin/ directory excluded from the archive (internal documentation, development files).
EXCLUDES     := docs tests phpunit.xml.dist composer.json composer.lock

VERSION      ?= $(shell ./scripts/version.sh)

ARCHIVE      := $(DIST_DIR)/$(PLUGIN_KEY)-$(VERSION).tar.gz
STAGE        := $(BUILD_DIR)/$(PLUGIN_KEY)

.DEFAULT_GOAL := help
.PHONY: help version package tag clean locales test tools quality cs-fix rector-fix

help:
	@sed -n '2,17p' $(firstword $(MAKEFILE_LIST)) | sed 's/^# \{0,1\}//'

version:
	@echo $(VERSION)

package: clean
	@mkdir -p $(STAGE) $(DIST_DIR)
	@# Tracked and untracked (not ignored) files of plugin/, in their current state (committed or not)
	git -C $(PLUGIN_DIR) ls-files -z --cached --others --exclude-standard --deduplicate | tar --null --ignore-failed-read -C $(PLUGIN_DIR) -T - -cf - | tar -x -C $(STAGE)
	@for e in $(EXCLUDES); do rm -rf "$(STAGE)/$$e"; done
	@# CHANGELOG.md and LICENSE (repository root) are part of the package
	@for f in CHANGELOG.md LICENSE; do \
	  cp "$$f" "$(STAGE)/$$f" || { echo "Error: $$f is missing"; exit 1; }; \
	done
	@# Inject the version derived from the tag into the package:
	@#  - PLUGIN_OIDCSSO_VERSION constant (setup.php)
	@#  - "Version" row of the README
	sed -i "s/\(define('PLUGIN_OIDCSSO_VERSION', '\)[^']*\('\)/\1$(VERSION)\2/" $(STAGE)/$(VERSION_FILE)
	sed -i 's/^\(| Version | \)[^ |]* |/\1$(VERSION) |/' $(STAGE)/README.md
	@grep -q "PLUGIN_OIDCSSO_VERSION', '$(VERSION)'" $(STAGE)/$(VERSION_FILE) \
	  || { echo "Error: version not injected into $(VERSION_FILE)"; exit 1; }
	@grep -q "^| Version | $(VERSION) |" $(STAGE)/README.md \
	  || { echo "Error: version not injected into README.md"; exit 1; }
	tar -czf $(ARCHIVE) -C $(BUILD_DIR) --owner=0 --group=0 --numeric-owner $(PLUGIN_KEY)
	cd $(DIST_DIR) && sha256sum $(notdir $(ARCHIVE)) > $(notdir $(ARCHIVE)).sha256
	@echo "Artifact: $(ARCHIVE)"
	@echo "Version:  $(VERSION)"

tag:
	@test "$(origin VERSION)" = "command line" || { echo "Usage: make tag VERSION=1.2.3"; exit 1; }
	@echo "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "VERSION must use the X.Y.Z format"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "Working tree is not clean: commit first."; exit 1; }
	@! git rev-parse -q --verify "refs/tags/v$(VERSION)" >/dev/null || { echo "Tag v$(VERSION) already exists."; exit 1; }
	@# Update CHANGELOG.md (Conventional Commits since the previous tag), commit it, then tag that commit
	./scripts/changelog.sh $(VERSION)
	git add CHANGELOG.md
	git commit -m "chore(release): $(VERSION)"
	git tag -a "v$(VERSION)" -m "Version $(VERSION)"
	@echo "Tag v$(VERSION) created (CHANGELOG.md updated and committed). Publish with: git push origin main v$(VERSION)"

# Translations: .pot extracted from the sources, .po -> .mo (.mo files are versioned, no gettext dependency).
locales:
	python3 -B scripts/locales.py extract
	python3 -B scripts/locales.py compile
	python3 -B scripts/locales.py check

clean:
	rm -rf $(BUILD_DIR) $(DIST_DIR)

# PHPUnit tests (unit + integration, transaction rolled back). A phpunit is needed in the container:
#   docker compose cp phpunit.phar glpi:/tmp/phpunit.phar   (PHPUnit 11 or 12; or composer require --dev)
PHPUNIT ?= /tmp/phpunit.phar
test:
	docker compose exec -w /var/www/glpi/plugins/$(PLUGIN_KEY) glpi php $(PHPUNIT) $(ARGS)

# Quality tools (tools/README.md), run in the official GLPI images through scripts/quality.sh.
tools:
	./scripts/quality.sh install

quality:
	./scripts/quality.sh all

cs-fix:
	./scripts/quality.sh cs-fix

rector-fix:
	./scripts/quality.sh rector-fix
