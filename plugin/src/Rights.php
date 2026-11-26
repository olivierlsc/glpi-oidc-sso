<?php

/**
 *  @package    oidcsso
 *  @version    dev
 *  @author
 *  @copyright  Copyright (c) 2026
 *  @license    Usage interne
 */

namespace GlpiPlugin\Oidcsso;

use RuntimeException;

/**
 * Habilitations par les règles natives de GLPI (« Règles d'affectation d'habilitations à un utilisateur ») : les claims
 * OIDC déclarés sur les fournisseurs deviennent des critères de ces règles (hook GLPI « use_rules »), le moteur est
 * déclenché à la connexion, et GLPI applique les actions (profils, entités, groupes, valeurs par défaut, refus).
 */
class Rights
{
    public const CRITERION_PROVIDER = 'oidc_provider';
    public const CRITERION_PREFIX   = 'oidc_claim_';

    /** Noms de claims d'une saisie « a, b c » (sans doublon). */
    public static function parseClaims(string $list): array
    {
        return array_values(array_unique(preg_split('/[\s,;]+/', $list, -1, PREG_SPLIT_NO_EMPTY)));
    }

    /** Claims déclarés par l'ensemble des fournisseurs. */
    public static function declaredClaims(): array
    {
        $claims = [];
        foreach (getAllDataFromTable(Provider::getTable()) as $row) {
            $claims = array_merge($claims, self::parseClaims((string) ($row['rule_claims'] ?? '')));
        }
        $claims = array_values(array_unique($claims));
        sort($claims);
        return $claims;
    }

    /** Critères ajoutés aux règles d'habilitation (hook getRuleCriteria). */
    public static function criteria(): array
    {
        $criteria = [
            'oidcsso' => 'OpenID Connect', // titre du groupe de critères
            self::CRITERION_PROVIDER => [
                'table'     => Provider::getTable(),
                'field'     => 'name',
                'name'      => __('OIDC provider', 'oidcsso'),
                'linkfield' => '',
                'type'      => 'dropdown',
                'virtual'   => true,
                'id'        => self::CRITERION_PROVIDER,
            ],
        ];
        foreach (self::declaredClaims() as $claim) {
            $criteria[self::CRITERION_PREFIX . $claim] = [
                'table'     => '',
                'field'     => self::CRITERION_PREFIX . $claim,
                'name'      => sprintf(__('OIDC claim: %s', 'oidcsso'), $claim),
                'linkfield' => '',
            ];
        }
        return $criteria;
    }

    /**
     * Règles d'habilitation qui utilisent au moins un critère OpenID Connect, pour l'écran du fournisseur.
     *
     * @return array<int,array{id:int,name:string,is_active:bool,has_action:bool}>
     */
    public static function oidcRules(): array
    {
        global $DB;

        $rules = [];
        $iterator = $DB->request([
            'SELECT'     => ['r.id', 'r.name', 'r.is_active'],
            'DISTINCT'   => true,
            'FROM'       => \Rule::getTable() . ' AS r',
            'INNER JOIN' => [\RuleCriteria::getTable() . ' AS c' => ['ON' => ['c' => 'rules_id', 'r' => 'id']]],
            'WHERE'      => [
                'r.sub_type' => \RuleRight::class,
                'OR'         => [
                    'c.criteria' => self::CRITERION_PROVIDER,
                    ['c.criteria' => ['LIKE', str_replace('_', '\\_', self::CRITERION_PREFIX) . '%']],
                ],
            ],
            'ORDER'      => 'r.name',
        ]);
        foreach ($iterator as $row) {
            $rules[] = [
                'id'         => (int) $row['id'],
                'name'       => (string) $row['name'],
                'is_active'  => (bool) $row['is_active'],
                'has_action' => \countElementsInTable(\RuleAction::getTable(), ['rules_id' => $row['id']]) > 0,
            ];
        }
        return $rules;
    }

    /**
     * Données évaluées par les règles (hook ruleCollectionPrepareInputDataForProcess). Vide hors connexion OIDC :
     * les autres authentifications ne fournissent pas de claims. Un claim à plusieurs valeurs est transmis en liste.
     */
    public static function ruleInput(array $params): array
    {
        if (!isset($params['oidc_provider'])) {
            return [];
        }
        $input  = [self::CRITERION_PROVIDER => (int) $params['oidc_provider']];
        $claims = (array) ($params['oidc_claims'] ?? []);
        foreach (self::declaredClaims() as $claim) {
            if (!array_key_exists($claim, $claims)) {
                continue;
            }
            $value = $claims[$claim];
            if (is_array($value)) {
                $input[self::CRITERION_PREFIX . $claim] = array_map('strval', array_values(array_filter($value, 'is_scalar')));
            } elseif (is_scalar($value)) {
                $input[self::CRITERION_PREFIX . $claim] = (string) $value;
            }
        }
        return $input;
    }

    /**
     * Évalue les règles d'habilitation pour une identité OIDC.
     *
     * @throws RuntimeException si une règle refuse la connexion.
     */
    public static function evaluate(Provider $provider, array $claims, string $login, string $email, ?\User $user = null): array
    {
        $groups = $user ? array_column(\Group_User::getUserGroups($user->getID()), 'id') : [];
        $result = (new \RuleRightCollection())->processAllRules($groups, [], [
            'type'          => \Auth::EXTERNAL,
            'login'         => $login,
            'email'         => $email,
            'oidc_provider' => (int) $provider->getID(),
            'oidc_claims'   => $claims,
        ]);
        if (isset($result['_deny_login']) || isset($result['_stop_import'])) {
            throw new RuntimeException(sprintf('Login of "%s" denied by a GLPI authorization rule.', $login));
        }
        return $result;
    }

    /**
     * Applique le résultat des règles : GLPI ajoute et retire les profils dynamiques, ajoute les groupes et pose les
     * valeurs par défaut. Avec $removeGroups, les groupes dynamiques que les règles ne donnent plus sont retirés.
     */
    public static function apply(\User $user, array $result, bool $removeGroups): void
    {
        $fields = array_filter($result, fn ($k) => !str_starts_with((string) $k, '_'), ARRAY_FILTER_USE_KEY);

        $user->willProcessRuleRight();
        $user->update(['id' => $user->getID(), '_ldap_rules' => $result['_ldap_rules'] ?? []] + $fields);

        if ($removeGroups) {
            $wanted     = array_map('intval', $result['_ldap_rules']['groups_id'] ?? []);
            $membership = new \Group_User();
            foreach ($membership->find(['users_id' => $user->getID(), 'is_dynamic' => 1]) as $row) {
                if (!in_array((int) $row['groups_id'], $wanted, true)) {
                    $membership->delete(['id' => $row['id']]);
                }
            }
        }

        $user->getFromDB($user->getID());
        Provider::ensureProfile($user);
    }
}
