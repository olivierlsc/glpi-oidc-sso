<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Oidcsso\Identity;

use GlpiPlugin\Oidcsso\Install\Schema;

use GlpiPlugin\Oidcsso\Identity\Exception\AccountRefusedException;
use GlpiPlugin\Oidcsso\Identity\Internal\AuditLog;
use GlpiPlugin\Oidcsso\Identity\Internal\ClaimReader;
use GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

/**
 * Finds or creates the GLPI user of a verified identity (ADR 004, ADR 005).
 *
 * Order: link on (iss, sub) in glpi_plugin_oidcsso_identities; then, when enabled, first link by
 * verified e-mail, by username, or transitional username link; then provisioning; then attribute
 * synchronisation and authorization rules (RuleRightCollection). Writes go through User,
 * UserEmail, Profile_User and Group_User so that rules, history and hooks apply. Claims are
 * untrusted.
 *
 * First link (identity not linked yet):
 * - by e-mail (link_by_email): the "email" claim, only when email_verified is boolean true; the
 *   candidates are the non-deleted users owning that address;
 * - by username (link_by_username) and transitional link (legacy_username_link): the mapped
 *   username claim; the candidates are the non-deleted users with that name, any authentication
 *   type;
 * - more than one candidate for a method, or two methods giving different users:
 *   ambiguous_match;
 * - the candidate must not be linked to another identity of the same issuer (already_linked) and
 *   must not be privileged (privileged_link_refused) unless link_privileged is on. The
 *   transitional link skips the privilege check only for accounts the former plugin most likely
 *   created (authtype EXTERNAL, auths_id 0, no password), ADR 004 option C.
 *
 * Nothing is written for a refused login: rules are evaluated before the link and the creation.
 */
final class AccountResolver
{
    /** Rights that make an account privileged when granted with UPDATE by any assigned profile (ADR 004). */
    public const PRIVILEGED_RIGHTS = ['config', 'profile', 'user', 'rule_ldap'];

    /** Claim bounds (ADR 005): scalars or lists of scalars only. */
    public const MAX_CLAIM_STRING_LENGTH = ClaimReader::MAX_STRING_LENGTH;
    public const MAX_CLAIM_LIST_ITEMS = ClaimReader::MAX_LIST_ITEMS;

    /** Standard claim used for the first link by e-mail (OIDC Core §5.1), with "email_verified". */
    private const EMAIL_CLAIM = 'email';

    public function __construct(
        private readonly ClockInterface $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * Link lookup, optional first link, provisioning, attribute sync, authorization rules.
     * Concurrent first logins: the unique index on identities decides; the loser re-reads.
     *
     * @throws AccountRefusedException
     */
    public function resolve(VerifiedIdentity $identity, ProviderPolicy $policy): ResolvedAccount
    {
        if ($identity->providerId !== $policy->providerId) {
            throw new \LogicException('The provider policy does not belong to the identity provider.');
        }
        if (
            $identity->issuer === '' || $identity->subject === ''
            || mb_strlen($identity->issuer, 'UTF-8') > ClaimReader::MAX_STRING_LENGTH
            || mb_strlen($identity->subject, 'UTF-8') > ClaimReader::MAX_STRING_LENGTH
        ) {
            throw $this->refuse(AccountRefusedException::REASON_INVALID_CLAIM, 'issuer or subject out of bounds', $policy);
        }

        $claims = new ClaimReader($identity->claims);
        $links  = new IdentityLinks($this->clock);

        $usersId = $links->findUserId($identity->issuer, $identity->subject);
        if ($usersId !== null) {
            $user = new \User();
            if ($user->getFromDB($usersId)) {
                return $this->finishExisting($user, LinkMethod::Existing, $identity, $policy, $claims, null);
            }
            // The user was purged: the link is meaningless, the identity is handled as a new one.
            $links->removeOrphan($identity->issuer, $identity->subject, $usersId);
            $this->logger?->warning('Link to a purged GLPI user removed.', ['provider' => $policy->providerId, 'users_id' => $usersId]);
        }

        return $this->resolveUnlinked($identity, $policy, $claims, $links);
    }

    private function resolveUnlinked(
        VerifiedIdentity $identity,
        ProviderPolicy $policy,
        ClaimReader $claims,
        IdentityLinks $links,
    ): ResolvedAccount {
        $username  = $this->username($claims, $policy);
        $candidate = $this->findCandidate($identity, $policy, $claims, $username);

        if ($candidate !== null) {
            [$user, $method] = $candidate;

            return $this->linkCandidate($user, $method, $identity, $policy, $claims, $links);
        }

        return $this->provision($identity, $policy, $claims, $links, $username);
    }

    /**
     * @return array{0:\User, 1:LinkMethod}|null
     *
     * @throws AccountRefusedException
     */
    private function findCandidate(
        VerifiedIdentity $identity,
        ProviderPolicy $policy,
        ClaimReader $claims,
        ?string $username,
    ): ?array {
        $byEmail = null;
        if ($policy->linkByEmail && $identity->emailVerified) {
            $email = $this->linkEmail($claims);
            if ($email !== null) {
                $ids = $this->usersByEmail($email);
                if (count($ids) > 1) {
                    throw $this->refuse(AccountRefusedException::REASON_AMBIGUOUS_MATCH, 'several users own the e-mail address', $policy);
                }
                $byEmail = $ids[0] ?? null;
            }
        }

        $byName = null;
        if (($policy->linkByUsername || $policy->legacyUsernameLink) && $username !== null) {
            $ids = $this->usersByName($username);
            if (count($ids) > 1) {
                throw $this->refuse(AccountRefusedException::REASON_AMBIGUOUS_MATCH, 'several users have the username', $policy);
            }
            $byName = $ids[0] ?? null;
        }

        if ($byEmail !== null && $byName !== null && $byEmail !== $byName) {
            throw $this->refuse(AccountRefusedException::REASON_AMBIGUOUS_MATCH, 'e-mail and username designate different users', $policy);
        }

        $usersId = $byEmail ?? $byName;
        if ($usersId === null) {
            return null;
        }
        $user = new \User();
        if (!$user->getFromDB($usersId)) {
            return null;
        }

        if ($byEmail !== null) {
            $method = LinkMethod::Email;
        } elseif ($policy->legacyUsernameLink && ($this->isFormerPluginAccount($user) || !$policy->linkByUsername)) {
            $method = LinkMethod::LegacyUsername;
        } else {
            $method = LinkMethod::Username;
        }

        return [$user, $method];
    }

    /** @throws AccountRefusedException */
    private function linkCandidate(
        \User $user,
        LinkMethod $method,
        VerifiedIdentity $identity,
        ProviderPolicy $policy,
        ClaimReader $claims,
        IdentityLinks $links,
    ): ResolvedAccount {
        $usersId = (int) $user->getID();

        $this->checkNotDeletedNorInactive($user, $policy);
        // Before any write: a first link to an account that cannot log in leaves no link behind.
        if (!self::isWithinValidity($user->fields)) {
            throw $this->refuse(AccountRefusedException::REASON_OUT_OF_VALIDITY, 'outside validity dates', $policy, $usersId);
        }
        if ($links->isUserLinkedForIssuer($usersId, $identity->issuer)) {
            throw $this->refuse(AccountRefusedException::REASON_ALREADY_LINKED, 'candidate linked to another identity of the issuer', $policy, $usersId);
        }
        $privilegeChecked = !($method === LinkMethod::LegacyUsername && $this->isFormerPluginAccount($user));
        if ($privilegeChecked && !$policy->linkPrivileged && $this->isPrivileged($usersId)) {
            throw $this->refuse(AccountRefusedException::REASON_PRIVILEGED_LINK_REFUSED, 'candidate is privileged', $policy, $usersId);
        }

        // Before any write: a denied login leaves no link behind.
        $rules = $this->evaluateRules($policy, $claims, (string) $user->fields['name'], $this->ruleEmail($identity, $claims, $policy), $user);

        $linked = $links->create($policy->providerId, $identity->issuer, $identity->subject, $usersId, $method);
        if ($linked === null) {
            throw $this->refuse(AccountRefusedException::REASON_ALREADY_LINKED, 'candidate linked meanwhile', $policy, $usersId);
        }
        if ($linked !== $usersId) {
            // Another request linked this identity meanwhile: use its link.
            return $this->reloadLinked($linked, $identity, $policy, $claims);
        }
        $this->recordLink($user, $method, $policy);

        return $this->finishExisting($user, $method, $identity, $policy, $claims, $rules);
    }

    /** @throws AccountRefusedException */
    private function provision(
        VerifiedIdentity $identity,
        ProviderPolicy $policy,
        ClaimReader $claims,
        IdentityLinks $links,
        ?string $username,
    ): ResolvedAccount {
        if (!$policy->provisionUsers) {
            $tried = $policy->linkByEmail || $policy->linkByUsername || $policy->legacyUsernameLink;
            throw $this->refuse(
                $tried ? AccountRefusedException::REASON_NOT_LINKED : AccountRefusedException::REASON_PROVISIONING_DISABLED,
                'unknown identity',
                $policy,
            );
        }
        if ($username === null) {
            throw $this->refuse(AccountRefusedException::REASON_INVALID_CLAIM, 'username claim missing', $policy);
        }
        if ($this->usernameExists($username)) {
            // Any authentication type, deleted users included: no duplicate, no reuse of a trashed account.
            throw $this->refuse(AccountRefusedException::REASON_USERNAME_TAKEN, 'username already used', $policy);
        }

        // Rules before the creation: no account is created for a refused login.
        $email = $this->contactEmail($identity, $claims, $policy);
        $rules = $this->evaluateRules($policy, $claims, $username, $this->ruleEmail($identity, $claims, $policy), null);

        $input = [
            'name'      => $username,
            'authtype'  => \Auth::EXTERNAL,
            'auths_id'  => 0,
            'is_active' => 1,
        ] + $this->mappedAttributes($claims, $policy);
        if ($email !== null) {
            $input['_useremails'] = [-1 => $email];
        }

        $user = new \User();
        $id   = $user->add($input);
        if (!$id) {
            // A concurrent first login of the same identity may have created it: re-read the link.
            $linked = $links->findUserId($identity->issuer, $identity->subject);
            if ($linked !== null) {
                return $this->reloadLinked($linked, $identity, $policy, $claims);
            }
            throw $this->refuse(AccountRefusedException::REASON_USERNAME_TAKEN, 'user creation failed', $policy);
        }
        $usersId = (int) $id;
        $user->getFromDB($usersId);

        $linked = $links->create($policy->providerId, $identity->issuer, $identity->subject, $usersId, LinkMethod::Provisioned);
        if ($linked !== $usersId) {
            // Lost the race: the account created here is removed, the winner's link is used.
            $user->delete(['id' => $usersId], true);
            if ($linked === null) {
                throw $this->refuse(AccountRefusedException::REASON_ALREADY_LINKED, 'concurrent link', $policy);
            }

            return $this->reloadLinked($linked, $identity, $policy, $claims);
        }

        AuditLog::event(sprintf(
            __('%1$s created by OpenID Connect provider %2$s', 'oidcsso'),
            $username,
            $policy->providerName,
        ));
        $this->logger?->info('GLPI user provisioned.', ['provider' => $policy->providerId, 'users_id' => $usersId]);

        // No session yet: assignments come from the rules, else the GLPI default profile.
        $this->applyRules($user, $rules, false, $policy);
        $this->checkFinalState($user, $policy);

        return new ResolvedAccount($user, LinkMethod::Provisioned, true);
    }

    /** @throws AccountRefusedException */
    private function reloadLinked(int $usersId, VerifiedIdentity $identity, ProviderPolicy $policy, ClaimReader $claims): ResolvedAccount
    {
        $user = new \User();
        if (!$user->getFromDB($usersId)) {
            throw $this->refuse(AccountRefusedException::REASON_SESSION_FAILED, 'linked user not found', $policy, $usersId);
        }

        return $this->finishExisting($user, LinkMethod::Existing, $identity, $policy, $claims, null);
    }

    /**
     * Existing or newly linked user: status, rules (a denial always applies), attribute and
     * authorization synchronisation when enabled, final status.
     *
     * @param array<string,mixed>|null $rules result already evaluated for this login
     *
     * @throws AccountRefusedException
     */
    private function finishExisting(
        \User $user,
        LinkMethod $method,
        VerifiedIdentity $identity,
        ProviderPolicy $policy,
        ClaimReader $claims,
        ?array $rules,
    ): ResolvedAccount {
        $this->checkNotDeletedNorInactive($user, $policy);
        $rules ??= $this->evaluateRules(
            $policy,
            $claims,
            (string) $user->fields['name'],
            $this->ruleEmail($identity, $claims, $policy),
            $user,
        );

        if ($policy->syncAttributes) {
            $this->syncAttributes($user, $identity, $claims, $policy);
        }
        if ($policy->syncProfiles) {
            $this->applyRules($user, $rules, $policy->syncGroups, $policy);
        }
        $this->checkFinalState($user, $policy);

        return new ResolvedAccount($user, $method, false);
    }

    // ---------------------------------------------------------------------------------------------
    // Claims

    /**
     * Username from the mapped claim: a single string accepted by Auth::isValidLogin(). null when
     * absent.
     *
     * @throws AccountRefusedException invalid_claim when present but invalid
     */
    private function username(ClaimReader $claims, ProviderPolicy $policy): ?string
    {
        $claim = $policy->attributeMap['name'] ?? '';
        if ($claim === '') {
            return null;
        }
        try {
            $name = $claims->scalarOnly($claim);
        } catch (\UnexpectedValueException $e) {
            throw $this->refuse(AccountRefusedException::REASON_INVALID_CLAIM, $e->getMessage(), $policy);
        }
        if ($name !== null && !\Auth::isValidLogin($name)) {
            throw $this->refuse(AccountRefusedException::REASON_INVALID_CLAIM, sprintf('Claim "%s" is not a valid GLPI login.', $claim), $policy);
        }

        return $name;
    }

    /** Verified address of the standard "email" claim, for the first link only. */
    private function linkEmail(ClaimReader $claims): ?string
    {
        try {
            $email = $claims->scalarOnly(self::EMAIL_CLAIM);
        } catch (\UnexpectedValueException) {
            return null;
        }

        return $email !== null && filter_var($email, FILTER_VALIDATE_EMAIL) !== false ? $email : null;
    }

    /**
     * Address of the mapped e-mail claim, to store on the user (see ruleEmail() for the rules). As in the
     * former code, an address that the provider explicitly declares unverified
     * ("email_verified": false) is not used when the mapped claim is "email"; other claims carry
     * no verification flag.
     */
    private function contactEmail(VerifiedIdentity $identity, ClaimReader $claims, ProviderPolicy $policy): ?string
    {
        $claim = $policy->attributeMap['email'] ?? '';
        if ($claim === '') {
            return null;
        }
        try {
            $email = $claims->first($claim);
        } catch (\UnexpectedValueException $e) {
            $this->logger?->notice('Mapped e-mail claim ignored: ' . $e->getMessage(), ['provider' => $policy->providerId]);
            return null;
        }
        if ($email === null || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            return null;
        }
        if ($claim === self::EMAIL_CLAIM && ($identity->claims['email_verified'] ?? null) === false) {
            return null;
        }

        return $email;
    }

    /**
     * E-mail given to the authorization rules (core e-mail criterion), ADR 015 U1 option A: only an
     * address the provider verified, i.e. the mapped claim is the standard "email" claim and
     * "email_verified" is boolean true. Otherwise '' (nothing given). An administrator who wants an
     * unverified address in the rules declares the claim as a rule claim (oidc_claim_email).
     */
    private function ruleEmail(VerifiedIdentity $identity, ClaimReader $claims, ProviderPolicy $policy): string
    {
        if (!$identity->emailVerified || ($policy->attributeMap['email'] ?? '') !== self::EMAIL_CLAIM) {
            return '';
        }

        return $this->contactEmail($identity, $claims, $policy) ?? '';
    }

    /**
     * Mapped attributes other than the login and the e-mail, converted to the GLPI format. Invalid
     * or unconvertible values are ignored (logged), never stored.
     *
     * @return array<string,string>
     */
    private function mappedAttributes(ClaimReader $claims, ProviderPolicy $policy): array
    {
        $values = [];
        foreach ($policy->attributeMap as $field => $claim) {
            if ($field === 'name' || $field === 'email' || $claim === '') {
                continue;
            }
            try {
                $value = $claims->first($claim);
            } catch (\UnexpectedValueException $e) {
                $this->logger?->notice('Mapped claim ignored: ' . $e->getMessage(), ['provider' => $policy->providerId]);
                continue;
            }
            if ($value === null) {
                continue;
            }
            $value = $this->convert($field, $value);
            if ($value !== null) {
                $values[$field] = $value;
            }
        }

        return $values;
    }

    /** Converts a claim value to the format GLPI expects; null when it cannot be converted. */
    private function convert(string $field, string $value): ?string
    {
        global $CFG_GLPI;

        switch ($field) {
            case 'language':
                // "fr", "fr-FR", "fr_fr" -> GLPI language code ("fr_FR").
                $wanted = strtolower(str_replace('-', '_', $value));
                $codes  = array_map('strval', array_keys($CFG_GLPI['languages'] ?? []));
                foreach ($codes as $code) {
                    if (strtolower($code) === $wanted) {
                        return $code;
                    }
                }
                foreach ($codes as $code) { // language only: "fr" -> "fr_FR" preferably
                    if (strtolower($code) === $wanted . '_' . $wanted) {
                        return $code;
                    }
                }
                foreach ($codes as $code) {
                    if (str_starts_with(strtolower($code), $wanted . '_')) {
                        return $code;
                    }
                }

                return null;

            case 'timezone':
                foreach (\DateTimeZone::listIdentifiers() as $tz) {
                    if (strcasecmp($tz, $value) === 0) {
                        return $tz;
                    }
                }

                return null;

            case 'begin_date':
            case 'end_date':
                if (ctype_digit($value)) { // Unix time, in seconds or milliseconds
                    $timestamp = (int) $value;
                    $timestamp = $timestamp > 99999999999 ? intdiv($timestamp, 1000) : $timestamp;
                } else {
                    $timestamp = strtotime($value);
                }
                // Range of the TIMESTAMP columns of glpi_users.
                if ($timestamp === false || $timestamp < 1 || $timestamp > 2147483647) {
                    return null;
                }

                return date('Y-m-d H:i:s', $timestamp);
        }

        return $value;
    }

    /**
     * Rule claims of the provider, typed and bounded. A declared claim that is present with an
     * invalid value refuses the login: dropping it could change what a rule grants.
     *
     * @return array<string,string|list<string>>
     *
     * @throws AccountRefusedException
     */
    private function ruleClaims(ClaimReader $claims, ProviderPolicy $policy): array
    {
        $values = [];
        foreach ($policy->ruleClaims as $claim) {
            try {
                $value = $claims->ruleValue($claim);
            } catch (\UnexpectedValueException $e) {
                throw $this->refuse(AccountRefusedException::REASON_INVALID_CLAIM, $e->getMessage(), $policy);
            }
            if ($value !== null) {
                $values[$claim] = $value;
            }
        }

        return $values;
    }

    // ---------------------------------------------------------------------------------------------
    // Users

    /** @return list<int> non-deleted users owning the address (case-insensitive) */
    private function usersByEmail(string $email): array
    {
        $ids = \User::getUsersIdByEmails($email, [\User::getTable() . '.is_deleted' => 0]);

        return array_values(array_unique(array_map('intval', $ids)));
    }

    /**
     * @return list<int> non-deleted users whose name is exactly $name, any authentication type.
     *
     * The column collation ignores case and accents ("Bob" and "bob"; "jerome" and "jérôme"): the
     * database match is filtered again byte for byte, so that a first link never takes the account
     * of a similar but different name (security review M1).
     */
    private function usersByName(string $name): array
    {
        global $DB;

        $ids = [];
        foreach ($DB->request(['SELECT' => ['id', 'name'], 'FROM' => \User::getTable(), 'WHERE' => ['name' => $name, 'is_deleted' => 0]]) as $row) {
            if ((string) $row['name'] === $name) {
                $ids[] = (int) $row['id'];
            }
        }

        return $ids;
    }

    private function usernameExists(string $name): bool
    {
        return countElementsInTable(\User::getTable(), ['name' => $name]) > 0;
    }

    /**
     * Account created by the former plugin (ADR 004 option C): recorded by the upgrade
     * (Schema::LEGACY_USERS), and still external without password. Accounts of another external
     * authentication look the same, hence the record (security review M2).
     */
    private function isFormerPluginAccount(\User $user): bool
    {
        return (int) $user->fields['authtype'] === \Auth::EXTERNAL
            && (int) $user->fields['auths_id'] === 0
            && ($user->fields['password'] ?? '') === ''
            && countElementsInTable(Schema::LEGACY_USERS, ['users_id' => (int) $user->getID()]) > 0;
    }

    /** Any assigned profile with UPDATE on one of PRIVILEGED_RIGHTS (ADR 004). */
    private function isPrivileged(int $usersId): bool
    {
        global $DB;

        $iterator = $DB->request([
            'SELECT'     => ['pr.rights'],
            'FROM'       => \Profile_User::getTable() . ' AS pu',
            'INNER JOIN' => [
                \ProfileRight::getTable() . ' AS pr' => ['ON' => ['pr' => 'profiles_id', 'pu' => 'profiles_id']],
            ],
            'WHERE'      => ['pu.users_id' => $usersId, 'pr.name' => self::PRIVILEGED_RIGHTS],
        ]);
        foreach ($iterator as $row) {
            if (((int) $row['rights'] & UPDATE) !== 0) {
                return true;
            }
        }

        return false;
    }

    /** @throws AccountRefusedException */
    private function checkNotDeletedNorInactive(\User $user, ProviderPolicy $policy): void
    {
        if ((int) $user->fields['is_deleted'] !== 0) {
            throw $this->refuse(AccountRefusedException::REASON_DELETED, 'user in the trash', $policy, (int) $user->getID());
        }
        if ((int) $user->fields['is_active'] !== 1) {
            throw $this->refuse(AccountRefusedException::REASON_INACTIVE, 'user inactive', $policy, (int) $user->getID());
        }
    }

    /**
     * Status after every write (rules may deactivate, synchronisation may change the validity
     * dates). Same comparison as Session::init(), which uses the PHP current time.
     *
     * @throws AccountRefusedException
     */
    private function checkFinalState(\User $user, ProviderPolicy $policy): void
    {
        $user->getFromDB((int) $user->getID());
        $this->checkNotDeletedNorInactive($user, $policy);
        if (!self::isWithinValidity($user->fields)) {
            throw $this->refuse(AccountRefusedException::REASON_OUT_OF_VALIDITY, 'outside validity dates', $policy, (int) $user->getID());
        }
    }

    /**
     * Same test as Session::init(): begin_date < now < end_date, null meaning no bound.
     *
     * @param array<string,mixed> $fields
     */
    public static function isWithinValidity(array $fields): bool
    {
        $now   = date('Y-m-d H:i:s');
        $begin = $fields['begin_date'] ?? null;
        $end   = $fields['end_date'] ?? null;

        return ($begin === null || $begin === '' || $begin < $now)
            && ($end === null || $end === '' || $end > $now);
    }

    /** Attribute synchronisation (sync_on_login): a missing or invalid claim never empties a field; the login is not changed. */
    private function syncAttributes(\User $user, VerifiedIdentity $identity, ClaimReader $claims, ProviderPolicy $policy): void
    {
        $changes = [];
        foreach ($this->mappedAttributes($claims, $policy) as $field => $value) {
            if ($value !== (string) ($user->fields[$field] ?? '')) {
                $changes[$field] = $value;
            }
        }
        if ($changes !== []) {
            if (!$user->update(['id' => $user->getID()] + $changes)) {
                $this->logger?->warning('Attribute synchronisation refused by GLPI.', ['provider' => $policy->providerId, 'users_id' => $user->getID()]);
            }
        }

        $email = $this->contactEmail($identity, $claims, $policy);
        if ($email !== null && strcasecmp($email, $user->getDefaultEmail()) !== 0) {
            $userEmail = new \UserEmail();
            // Exact address of the user, if already known: it becomes the default one.
            $found = $userEmail->find(['users_id' => $user->getID(), 'email' => $email], [], 1);
            if ($found !== []) {
                $row = reset($found);
                $userEmail->update(['id' => $row['id'], 'is_default' => 1]);
            } else {
                $userEmail->add(['users_id' => $user->getID(), 'email' => $email, 'is_default' => 1]);
            }
        }
        $user->getFromDB((int) $user->getID());
    }

    // ---------------------------------------------------------------------------------------------
    // Authorization rules (moved from Rights, ADR 005)

    /**
     * Evaluates the authorization rules (RuleRightCollection) with the OIDC criteria
     * (OidcRuleCriteria::ruleInput() reads "oidc_provider" and "oidc_claims").
     *
     * @return array<string,mixed>
     *
     * @throws AccountRefusedException denied_by_rule on _deny_login or _stop_import
     */
    private function evaluateRules(ProviderPolicy $policy, ClaimReader $claims, string $login, string $email, ?\User $user): array
    {
        $groups = $user !== null ? array_column(\Group_User::getUserGroups((int) $user->getID()), 'id') : [];

        $result = (new \RuleRightCollection())->processAllRules($groups, [], [
            'type'          => \Auth::EXTERNAL,
            'login'         => $login,
            'email'         => $email,
            'oidc_provider' => $policy->providerId,
            'oidc_claims'   => $this->ruleClaims($claims, $policy),
        ]);
        if (isset($result['_deny_login']) || isset($result['_stop_import'])) {
            throw $this->refuse(AccountRefusedException::REASON_DENIED_BY_RULE, 'denied by an authorization rule', $policy, $user !== null ? (int) $user->getID() : null);
        }

        return is_array($result) ? $result : [];
    }

    /**
     * Applies the result of the rules: GLPI adds and removes the dynamic profiles, adds the groups
     * and sets the default values. With $removeGroups, the dynamic groups the rules no longer give
     * are removed. Manual (non-dynamic) assignments are never touched.
     *
     * @param array<string,mixed> $result
     *
     * @throws AccountRefusedException no_profile when GLPI has no default profile for a user without any
     */
    private function applyRules(\User $user, array $result, bool $removeGroups, ProviderPolicy $policy): void
    {
        $fields = array_filter($result, static fn ($key): bool => !str_starts_with((string) $key, '_'), ARRAY_FILTER_USE_KEY);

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

        $user->getFromDB((int) $user->getID());
        $this->ensureProfile($user, $policy);
    }

    /**
     * A user without any assignment gets the GLPI default profile (without one, the login fails).
     * Not recursive, and flagged "dynamic / default profile" as GLPI does, so that it disappears as
     * soon as an authorization rule grants a right.
     *
     * @throws AccountRefusedException
     */
    private function ensureProfile(\User $user, ProviderPolicy $policy): void
    {
        if (countElementsInTable(\Profile_User::getTable(), ['users_id' => $user->getID()]) > 0) {
            return;
        }
        $default = (int) \Profile::getDefault();
        if ($default <= 0) {
            throw $this->refuse(AccountRefusedException::REASON_NO_PROFILE, 'no GLPI default profile', $policy, (int) $user->getID());
        }
        (new \Profile_User())->add([
            'users_id'           => $user->getID(),
            'profiles_id'        => $default,
            'entities_id'        => (int) ($user->fields['entities_id'] ?? 0),
            'is_recursive'       => 0,
            'is_dynamic'         => 1,
            'is_default_profile' => 1,
        ]);
    }

    // ---------------------------------------------------------------------------------------------
    // Audit

    private function recordLink(\User $user, LinkMethod $method, ProviderPolicy $policy): void
    {
        AuditLog::event(sprintf(
            __('%1$s linked to an identity of OpenID Connect provider %2$s (method: %3$s)', 'oidcsso'),
            (string) $user->fields['name'],
            $policy->providerName,
            $method->value,
        ));
        AuditLog::userHistory((int) $user->getID(), sprintf(
            __('Linked to an identity of OpenID Connect provider %1$s (method: %2$s)', 'oidcsso'),
            $policy->providerName,
            $method->value,
        ));
        $this->logger?->info('Identity linked.', [
            'provider' => $policy->providerId,
            'users_id' => $user->getID(),
            'method'   => $method->value,
        ]);
    }

    /** Builds the refusal and logs its technical cause (no claim value, no token). */
    private function refuse(string $reason, string $cause, ProviderPolicy $policy, ?int $usersId = null): AccountRefusedException
    {
        $this->logger?->notice('Account refused: ' . $cause, [
            'provider' => $policy->providerId,
            'reason'   => $reason,
            'users_id' => $usersId,
        ]);

        return new AccountRefusedException($reason);
    }
}
