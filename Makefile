# Build du plugin GLPI oidcsso -> archive tar.gz versionnée à partir des tags git.
#
#   make              affiche l'aide
#   make version      affiche la version déduite de git
#   make package      construit dist/oidcsso-<version>.tar.gz (+ .sha256), CHANGELOG.md inclus
#   make tag VERSION=1.2.3  met à jour CHANGELOG.md, le commite et crée le tag annoté v1.2.3
#   make clean        supprime build/ et dist/
#   make locales      régénère plugin/locales/oidcsso.pot et compile les .po en .mo
#   make test         lance PHPUnit dans le conteneur glpi (PHPUNIT=chemin du phar ou de vendor/bin/phpunit)
#
# Version : issue de `git describe --tags` (préfixe « v » retiré).
#   tag v1.2.3 sur HEAD       -> 1.2.3
#   3 commits après v1.2.3    -> 1.2.3-3
#   aucun tag                 -> dev
# On peut forcer une version : make package VERSION=1.2.3

PLUGIN_KEY   := oidcsso
PLUGIN_DIR   := plugin
VERSION_FILE := setup.php
BUILD_DIR    := build
DIST_DIR     := dist

# Éléments du dossier plugin/ exclus de l'archive (documentation interne, fichiers de dev).
EXCLUDES     := docs tests phpunit.xml.dist

VERSION      ?= $(shell ./scripts/version.sh)

ARCHIVE      := $(DIST_DIR)/$(PLUGIN_KEY)-$(VERSION).tar.gz
STAGE        := $(BUILD_DIR)/$(PLUGIN_KEY)

.DEFAULT_GOAL := help
.PHONY: help version package tag clean locales test 

help:
	@sed -n '2,14p' $(firstword $(MAKEFILE_LIST)) | sed 's/^# \{0,1\}//'

version:
	@echo $(VERSION)

package: clean
	@mkdir -p $(STAGE) $(DIST_DIR)
	@# Fichiers suivis + non suivis (hors .gitignore) de plugin/, dans leur état courant (commités ou non)
	git -C $(PLUGIN_DIR) ls-files -z --cached --others --exclude-standard --deduplicate | tar --null --ignore-failed-read -C $(PLUGIN_DIR) -T - -cf - | tar -x -C $(STAGE)
	@for e in $(EXCLUDES); do rm -rf "$(STAGE)/$$e"; done
	@# CHANGELOG.md (racine du dépôt) fait partie du package
	@cp CHANGELOG.md $(STAGE)/CHANGELOG.md \
	  || { echo "Erreur : CHANGELOG.md absent"; exit 1; }
	@# Injecte la version déduite du tag dans tout le package :
	@#  - constante PLUGIN_OIDCSSO_VERSION (setup.php)
	@#  - en-têtes « @version » de tous les fichiers PHP
	@#  - ligne « Version » du README
	sed -i "s/\(define('PLUGIN_OIDCSSO_VERSION', '\)[^']*\('\)/\1$(VERSION)\2/" $(STAGE)/$(VERSION_FILE)
	grep -rIl --exclude-dir=vendor -e '@version  *[^ ]' $(STAGE) | xargs -r sed -i 's/\(@version  *\)[^ ]*/\1$(VERSION)/'
	sed -i 's/^\(| Version | \)[^ |]* |/\1$(VERSION) |/' $(STAGE)/README.md
	@grep -q "PLUGIN_OIDCSSO_VERSION', '$(VERSION)'" $(STAGE)/$(VERSION_FILE) \
	  || { echo "Erreur : version non injectée dans $(VERSION_FILE)"; exit 1; }
	@bad=$$(grep -rIh --exclude-dir=vendor -e '@version  *[^ ]' $(STAGE) | grep -vc -e '@version  *$(VERSION)$$'); \
	  if [ "$$bad" != "0" ]; then echo "Erreur : $$bad en-tête(s) @version non mis à jour"; exit 1; fi
	@grep -q "^| Version | $(VERSION) |" $(STAGE)/README.md \
	  || { echo "Erreur : version non injectée dans README.md"; exit 1; }
	tar -czf $(ARCHIVE) -C $(BUILD_DIR) --owner=0 --group=0 --numeric-owner $(PLUGIN_KEY)
	cd $(DIST_DIR) && sha256sum $(notdir $(ARCHIVE)) > $(notdir $(ARCHIVE)).sha256
	@echo "Artefact : $(ARCHIVE)"
	@echo "Version  : $(VERSION)"

tag:
	@test "$(origin VERSION)" = "command line" || { echo "Usage : make tag VERSION=1.2.3"; exit 1; }
	@echo "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "VERSION doit être au format X.Y.Z"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "Arbre de travail non propre : commitez d'abord."; exit 1; }
	@! git rev-parse -q --verify "refs/tags/v$(VERSION)" >/dev/null || { echo "Le tag v$(VERSION) existe déjà."; exit 1; }
	@# Met à jour CHANGELOG.md (commits depuis le tag précédent), le commite, puis tague ce commit
	./scripts/changelog.sh $(VERSION)
	git add CHANGELOG.md
	git commit -m "Changelog v$(VERSION)"
	git tag -a "v$(VERSION)" -m "Version $(VERSION)"
	@echo "Tag v$(VERSION) créé (CHANGELOG.md mis à jour et commité). Publier avec : git push origin main v$(VERSION)"

# Traductions : .pot extrait des sources, .po -> .mo (les .mo sont versionnés, aucune dépendance à gettext).
locales:
	python3 -B scripts/locales.py extract
	python3 -B scripts/locales.py compile
	python3 -B scripts/locales.py check

clean:
	rm -rf $(BUILD_DIR) $(DIST_DIR)

# Tests PHPUnit (unitaires + intégration, transaction annulée). Il faut un phpunit dans le conteneur :
#   docker compose cp phpunit.phar glpi:/tmp/phpunit.phar   (PHPUnit 11 ou 12 ; ou composer require --dev)
PHPUNIT ?= /tmp/phpunit.phar
test:
	docker compose exec -w /var/www/glpi/plugins/$(PLUGIN_KEY) glpi php $(PHPUNIT) $(ARGS)
