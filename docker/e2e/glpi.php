<?php

/**
 * Test-stack helper run inside a GLPI container of the "e2e" profile, never on a real instance:
 *
 *   docker/e2e.sh compose exec -T glpi11 php -- <command> [args...] < docker/e2e/glpi.php
 *
 * Commands (output: one JSON document):
 *   provider <client_id> <client_secret> [column=value...]  create or update the provider of id 1
 *   set-provider column=value...                           update the provider of id 1
 *   user <name>                                            user row, its link and its profiles
 *   create-user <name> [profile name]                      local user without password
 *   set-user <name> column=value...                        update a user (e.g. is_active=0)
 *   totp <name> <base32 secret|off>                        enable or disable GLPI TOTP
 *   delete-user <name>                                     purge a user and its links
 *   unlink <name>                                          remove the identity links of a user
 *   sessions                                               rows of the plugin sessions table
 *
 * Every value here is a dummy test value.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Olivier LIN-SI-CHENG
 */

declare(strict_types=1);

require '/var/www/glpi/vendor/autoload.php';
(new Glpi\Kernel\Kernel('production'))->boot();

use Glpi\Security\TOTPManager;
use GlpiPlugin\Oidcsso\Install\Schema;

/** @var \DBmysql $DB */
global $DB;

$args    = array_slice($argv, 1);
$command = array_shift($args) ?? '';

/** @return array<string,string> */
function pairs(array $args): array
{
    $values = [];
    foreach ($args as $arg) {
        [$key, $value] = explode('=', $arg, 2) + [1 => ''];
        $values[$key] = $value;
    }
    return $values;
}

function userId(string $name): int
{
    global $DB;
    $row = $DB->request(['SELECT' => 'id', 'FROM' => 'glpi_users', 'WHERE' => ['name' => $name]])->current();
    if ($row === null) {
        fwrite(STDERR, "Unknown user $name\n");
        exit(1);
    }
    return (int) $row['id'];
}

function out(mixed $data): void
{
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
}

switch ($command) {
    case 'provider':
        [$clientId, $secret] = [$args[0] ?? '', $args[1] ?? ''];
        $fields = [
            'name'          => 'Keycloak',
            'issuer'        => 'http://keycloak.test:18080/realms/oidcsso',
            'client_id'     => $clientId,
            'client_secret' => (new GLPIKey())->encrypt($secret),
            'scope'         => 'openid profile email',
            'map_name'      => 'preferred_username',
            'is_active'     => 1,
        ] + pairs(array_slice($args, 2));
        if ($DB->request(['FROM' => Schema::PROVIDERS, 'WHERE' => ['id' => 1]])->count() === 0) {
            $DB->insert(Schema::PROVIDERS, ['id' => 1] + $fields);
        } else {
            $DB->update(Schema::PROVIDERS, $fields, ['id' => 1]);
        }
        $row = $DB->request(['FROM' => Schema::PROVIDERS, 'WHERE' => ['id' => 1]])->current();
        unset($row['client_secret']);
        out($row);
        break;

    case 'set-provider':
        $DB->update(Schema::PROVIDERS, pairs($args), ['id' => 1]);
        out(['updated' => pairs($args)]);
        break;

    case 'user':
        $row = $DB->request(['FROM' => 'glpi_users', 'WHERE' => ['name' => $args[0] ?? '']])->current();
        if ($row === null) {
            out(null);
            break;
        }
        $links = iterator_to_array($DB->request(['SELECT' => ['providers_id', 'link_method'], 'FROM' => Schema::IDENTITIES, 'WHERE' => ['users_id' => $row['id']]]), false);
        $profiles = iterator_to_array($DB->request([
            'SELECT' => ['glpi_profiles.name', 'glpi_profiles_users.is_dynamic'],
            'FROM'   => 'glpi_profiles_users',
            'INNER JOIN' => ['glpi_profiles' => ['ON' => ['glpi_profiles_users' => 'profiles_id', 'glpi_profiles' => 'id']]],
            'WHERE'  => ['users_id' => $row['id']],
        ]), false);
        $emails = array_column(iterator_to_array($DB->request(['SELECT' => 'email', 'FROM' => 'glpi_useremails', 'WHERE' => ['users_id' => $row['id']]]), false), 'email');
        out([
            'id' => (int) $row['id'], 'name' => $row['name'], 'is_active' => (int) $row['is_active'],
            'authtype' => (int) $row['authtype'], 'has_password' => ($row['password'] ?? '') !== '',
            'links' => $links, 'profiles' => $profiles, 'emails' => $emails,
        ]);
        break;

    case 'create-user':
        $user = new User();
        $id = $user->add(['name' => $args[0], 'is_active' => 1, 'authtype' => Auth::DB_GLPI]);
        if (isset($args[1])) {
            $profile = $DB->request(['SELECT' => 'id', 'FROM' => 'glpi_profiles', 'WHERE' => ['name' => $args[1]]])->current();
            (new Profile_User())->add(['users_id' => $id, 'profiles_id' => $profile['id'], 'entities_id' => 0, 'is_recursive' => 1]);
        }
        out(['id' => $id]);
        break;

    case 'set-user':
        $DB->update('glpi_users', pairs(array_slice($args, 1)), ['id' => userId($args[0])]);
        out(['updated' => $args[0]]);
        break;

    case 'totp':
        $id = userId($args[0]);
        $totp = new TOTPManager();
        if (($args[1] ?? 'off') === 'off') {
            $DB->update('glpi_users', ['2fa' => null], ['id' => $id]);
        } else {
            $totp->setSecretForUser($id, $args[1]);
        }
        out(['users_id' => $id, 'enabled' => $totp->is2FAEnabled($id)]);
        break;

    case 'delete-user':
        $id = userId($args[0]);
        $DB->delete(Schema::IDENTITIES, ['users_id' => $id]);
        (new User())->delete(['id' => $id], true);
        out(['deleted' => $args[0]]);
        break;

    case 'unlink':
        $DB->delete(Schema::IDENTITIES, ['users_id' => userId($args[0])]);
        out(['unlinked' => $args[0]]);
        break;

    case 'sessions':
        out(iterator_to_array($DB->request([
            'SELECT' => ['providers_id', 'users_id', 'date_revoked', 'date_closed'],
            'FROM'   => Schema::SESSIONS,
            'ORDER'  => 'users_id',
        ]), false));
        break;

    default:
        fwrite(STDERR, "Unknown command\n");
        exit(2);
}
