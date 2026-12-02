#!/usr/bin/env bash
# Quality tools of the plugin (tools/composer.json), run in the official GLPI image so that PHPStan
# and Rector see the classes of the core. Same commands locally ("make quality") and in the CI.
#
#   scripts/quality.sh install        install the tools in tools/vendor (Composer image)
#   scripts/quality.sh cs-check       PHP-CS-Fixer, check only
#   scripts/quality.sh cs-fix         PHP-CS-Fixer, fix the files
#   scripts/quality.sh rector-check   Rector, dry run
#   scripts/quality.sh rector-fix     Rector, fix the files
#   scripts/quality.sh phpstan 11|12  PHPStan against GLPI 11 or GLPI 12
#   scripts/quality.sh twig-check     twigcs with the GLPI Twig ruleset
#   scripts/quality.sh all            every check (no fix)
#
# GLPI11_VERSION and GLPI12_VERSION select the images, as for the test stacks (docker-compose.yml).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
glpi11=${GLPI11_VERSION:-11.0.13}
glpi12=${GLPI12_VERSION:-12.0.2}
composer_image=${COMPOSER_IMAGE:-composer:2.8}

# Read-only mount for the checks, writable one for the fixes; files keep the owner of the caller.
run() {
    local image=$1 mode=$2
    shift 2
    docker run --rm --entrypoint php -u "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$root:/repo:$mode" -w /repo "glpi/glpi:$image" "$@"
}

require_tools() {
    [[ -x "$root/tools/vendor/bin/phpstan" ]] || { echo "Tools not installed: run 'make tools'." >&2; exit 1; }
}

command=${1:-}
case "$command" in
    install)
        docker run --rm -u "$(id -u):$(id -g)" -e COMPOSER_HOME=/tmp/composer \
            -v "$root/tools:/app" -w /app "$composer_image" install --no-interaction --no-progress
        ;;
    cs-check)
        require_tools
        run "$glpi12" ro tools/vendor/bin/php-cs-fixer check --config=.php-cs-fixer.dist.php --show-progress=none --diff
        ;;
    cs-fix)
        require_tools
        run "$glpi12" rw tools/vendor/bin/php-cs-fixer fix --config=.php-cs-fixer.dist.php --show-progress=none
        ;;
    rector-check)
        require_tools
        run "$glpi12" ro tools/vendor/bin/rector process --dry-run --no-progress-bar
        ;;
    rector-fix)
        require_tools
        run "$glpi12" rw tools/vendor/bin/rector process --no-progress-bar
        ;;
    phpstan)
        require_tools
        case "${2:-}" in
            11) image=$glpi11 ;;
            12) image=$glpi12 ;;
            *) echo "Usage: $0 phpstan 11|12" >&2; exit 1 ;;
        esac
        run "$image" ro tools/vendor/bin/phpstan analyse -c "tools/phpstan/glpi$2.neon" --no-progress --memory-limit=1G
        ;;
    twig-check)
        require_tools
        run "$glpi12" ro tools/vendor/bin/twigcs --no-interaction --ruleset='OidcssoTools\GlpiTwigRuleset' plugin/templates
        ;;
    all)
        status=0
        for check in cs-check rector-check "phpstan 11" "phpstan 12" twig-check; do
            echo "== $check"
            # shellcheck disable=SC2086 # "phpstan 11" is split on purpose
            "$0" $check || status=1
        done
        exit $status
        ;;
    *)
        sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
        exit 1
        ;;
esac
