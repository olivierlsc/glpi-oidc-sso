#!/usr/bin/env bash
#
# Drives the disposable test stack of docker-compose.yml (profile "e2e").
#
#   docker/e2e.sh up [11] [12] [keycloak]    start services (default: all three) and wait for them
#   docker/e2e.sh install <11|12>            install and activate the plugin, set url_base
#   docker/e2e.sh test <11|12> [args...]     run PHPUnit with the given arguments
#   docker/e2e.sh lifecycle <11|12> [args]  run the destructive schema tests (install, upgrade, uninstall)
#   docker/e2e.sh compose [args...]          run docker compose on the test project
#   docker/e2e.sh down                       remove the containers and volumes of the test project
#
# Environment:
#   E2E_PROJECT           compose project name (default: oidcsso-e2e)
#   E2E_PLUGIN_SOURCE     plugin directory under test (default: plugin/)
#   E2E_MAX_GLPI          when set (e.g. 12.99.99), test a copy of the plugin whose declared maximum
#                         GLPI version is replaced by this value. The sources are not modified.
#   SESSION_COOKIE_SAMESITE  Strict (default) or Lax; run "up" again after changing it
#   PHPUNIT_PHAR          local PHPUnit phar (default: download of PHPUnit 12 into build/e2e/)
#   GLPI11_VERSION, GLPI12_VERSION, KEYCLOAK_VERSION, GLPI11_PORT, GLPI12_PORT, KEYCLOAK_PORT,
#   GLPI11_URL, GLPI12_URL: see docker-compose.yml
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
project=${E2E_PROJECT:-oidcsso-e2e}
source_dir=$(realpath "${E2E_PLUGIN_SOURCE:-$root/plugin}")

# The development stack belongs to the project named after the directory: never act on it.
if [[ $project != *e2e* ]]; then
    echo "E2E_PROJECT must contain 'e2e' (got '$project')." >&2
    exit 2
fi

if [[ -n ${E2E_MAX_GLPI:-} ]]; then
    [[ $E2E_MAX_GLPI =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "E2E_MAX_GLPI must be X.Y.Z." >&2; exit 2; }
    export E2E_PLUGIN_DIR="$root/build/$project/plugin"
else
    export E2E_PLUGIN_DIR="$source_dir"
fi

compose() {
    docker compose --project-directory "$root" -f "$root/docker-compose.yml" -p "$project" --profile e2e "$@"
}

# Refreshes the patched copy. The directory itself is kept: containers have it bind-mounted.
stage() {
    [[ -n ${E2E_MAX_GLPI:-} ]] || return 0
    mkdir -p "$E2E_PLUGIN_DIR"
    find "$E2E_PLUGIN_DIR" -mindepth 1 -delete
    cp -a "$source_dir/." "$E2E_PLUGIN_DIR/"
    sed -i "s/\(define('PLUGIN_OIDCSSO_MAX_GLPI', '\)[^']*\('\)/\1$E2E_MAX_GLPI\2/" "$E2E_PLUGIN_DIR/setup.php"
    grep -q "PLUGIN_OIDCSSO_MAX_GLPI', '$E2E_MAX_GLPI'" "$E2E_PLUGIN_DIR/setup.php" \
        || { echo "Could not replace the maximum GLPI version in the copy." >&2; exit 1; }
}

glpi_service() {
    case ${1:-} in
        11|12) echo "glpi$1" ;;
        *) echo "Expected GLPI version 11 or 12." >&2; exit 2 ;;
    esac
}

command=${1:-}
[[ $# -gt 0 ]] && shift

case $command in
    up)
        [[ $# -gt 0 ]] || set -- 11 12 keycloak
        services=()
        for name in "$@"; do
            if [[ $name == keycloak ]]; then services+=(keycloak); else services+=("$(glpi_service "$name")"); fi
        done
        stage
        compose up -d --wait --wait-timeout 600 "${services[@]}"
        ;;
    install)
        service=$(glpi_service "${1:-}")
        stage
        url_variable="GLPI${1}_URL"
        port_variable="GLPI${1}_PORT"
        url=${!url_variable:-http://localhost:${!port_variable:-180$1}}
        compose exec -T "$service" bin/console plugin:install --username=glpi oidcsso
        compose exec -T "$service" bin/console plugin:activate oidcsso
        # Check the resulting state instead of relying on the exit status of "plugin:activate".
        compose exec -T "$service" bin/console config:set url_base "$url"
        compose exec -T "$service" php -r '
            require "/var/www/glpi/vendor/autoload.php";
            (new Glpi\Kernel\Kernel("production"))->boot();
            exit(Plugin::isPluginActive("oidcsso") ? 0 : 1);
        ' || { echo "The plugin is not active on $service." >&2; exit 1; }
        ;;
    test)
        service=$(glpi_service "${1:-}")
        shift
        stage
        phar=${PHPUNIT_PHAR:-$root/build/e2e/phpunit-12.phar}
        if [[ ! -f $phar ]]; then
            mkdir -p "$(dirname "$phar")"
            curl -fsSL -o "$phar" https://phar.phpunit.de/phpunit-12.phar
        fi
        compose cp "$phar" "$service:/tmp/phpunit.phar"
        compose exec -T -w /var/www/glpi/plugins/oidcsso "$service" php /tmp/phpunit.phar "$@"
        ;;
    lifecycle)
        service=$(glpi_service "${1:-}")
        version=$1
        shift
        stage
        "$0" test "$version" --version >/dev/null # fetches and copies PHPUnit
        # Drops and recreates the plugin tables: only ever on this disposable project.
        compose exec -T -e OIDCSSO_SCHEMA_TESTS=1 -w /var/www/glpi/plugins/oidcsso "$service" \
            php /tmp/phpunit.phar --testsuite lifecycle "$@"
        ;;
    compose)
        compose "$@"
        ;;
    down)
        # Only the resources of this compose project; bind-mounted directories are left alone.
        compose down --volumes --remove-orphans
        ;;
    *)
        sed -n '3,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        exit 2
        ;;
esac
