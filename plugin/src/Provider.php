<?php

/**
 *  @package    oidcsso
 *  @version    dev
 *  @author
 *  @copyright  Copyright (c) 2026
 *  @license    Usage interne
 */

namespace GlpiPlugin\Oidcsso;

use CommonDBTM;
use Config;
use Glpi\Application\View\TemplateRenderer;
use GLPIKey;
use Session;

/**
 * Fournisseur d'identité OpenID Connect (OP) déclaré par un administrateur.
 */
class Provider extends CommonDBTM
{
    private const DEFAULT_SCOPE = 'openid profile email';

    public static $rightname = 'config';

    /**
     * Attributs GLPI mappables : champ de table => libellé. `name` (identifiant) est le seul obligatoire.
     * Les colonnes de mapping sont préfixées « map_ ».
     */
    public const MAPPING = [
        'name'                => 'Username',
        'realname'            => 'Last name',
        'firstname'           => 'First name',
        'email'               => 'Email',
        'phone'               => 'Phone',
        'mobile'              => 'Mobile phone',
        'registration_number' => 'Registration number',
        'phone2'              => 'Phone 2',
        'nickname'            => 'Nickname',
        'language'            => 'Language',
        'timezone'            => 'Time zone',
        'begin_date'          => 'Valid from',
        'end_date'            => 'Valid until',
    ];

    /** Valeurs proposées par défaut (claims OIDC standard). */
    public const MAPPING_DEFAULTS = [
        'name'                => 'login',
        'realname'            => 'family_name',
        'firstname'           => 'given_name',
        'email'               => 'email',
        'phone'               => 'phone_number',
        'mobile'              => '',
        'registration_number' => 'employee_number',
        'phone2'              => '',
        'nickname'            => '',
        'language'            => '',
        'timezone'            => '',
        'begin_date'          => '',
        'end_date'            => '',
    ];

    /** Claim contenant les rôles, par défaut (mapping rôles -> profils GLPI). */

    public static function getTypeName($nb = 0): string
    {
        return _n('OIDC identity provider', 'OIDC identity providers', $nb, 'oidcsso');
    }

    public static function getIcon(): string
    {
        return 'ti ti-id-badge-2';
    }

    public static function canCreate(): bool
    {
        return (bool) Session::haveRight(self::$rightname, UPDATE);
    }

    /** Le droit « config » n'a pas de bit PURGE : la suppression définitive suit le droit de modification. */
    public static function canPurge(): bool
    {
        return (bool) Session::haveRight(self::$rightname, UPDATE);
    }

    public static function getMenuContent(): array
    {
        $menu = [];
        if (Session::haveRight(self::$rightname, READ)) {
            $menu['title'] = self::getTypeName(Session::getPluralNumber());
            $menu['page']  = self::getSearchURL(false);
            $menu['icon']  = self::getIcon();
            $menu['links'] = ['search' => self::getSearchURL(false), 'add' => self::getFormURL(false)];
        }
        return $menu;
    }

    public function rawSearchOptions(): array
    {
        $t = $this->getTable();
        return [
            ['id' => 'common', 'name' => self::getTypeName(Session::getPluralNumber())],
            ['id' => 1, 'table' => $t, 'field' => 'name', 'name' => __('Name'),
                'datatype' => 'itemlink', 'massiveaction' => false],
            ['id' => 2, 'table' => $t, 'field' => 'id', 'name' => __('ID'),
                'datatype' => 'number', 'massiveaction' => false],
            ['id' => 3, 'table' => $t, 'field' => 'issuer', 'name' => __('Issuer', 'oidcsso'),
                'datatype' => 'string'],
            ['id' => 4, 'table' => $t, 'field' => 'client_id', 'name' => __('Client ID', 'oidcsso'),
                'datatype' => 'string'],
            ['id' => 5, 'table' => $t, 'field' => 'is_active', 'name' => __('Active'),
                'datatype' => 'bool'],
        ];
    }

    public function defineTabs($options = []): array
    {
        $tabs = [];
        $this->addDefaultFormTab($tabs);
        return $tabs;
    }

    public function showForm($ID, array $options = []): bool
    {
        $this->initForm($ID, $options);
        $rules = Rights::oidcRules();
        // Critères que ce fournisseur apporte aux règles (d'après les valeurs enregistrées).
        $criteria = [__('OIDC provider', 'oidcsso')];
        foreach (Rights::parseClaims((string) ($this->fields['rule_claims'] ?? '')) as $claim) {
            $criteria[] = sprintf(__('OIDC claim: %s', 'oidcsso'), $claim);
        }
        // Saisie des claims : ceux du fournisseur, puis ceux déjà déclarés sur les autres. Aucun nom n'est imposé.
        $selected = Rights::parseClaims((string) ($this->fields['rule_claims'] ?? ''));
        $options  = array_values(array_unique(array_merge($selected, Rights::declaredClaims())));
        // Même saisie pour les scopes. Après un enregistrement refusé, GLPI peut restituer la liste saisie.
        $scopes = self::parseScopes($this->fields['scope'] ?? '') ?: self::parseScopes(self::DEFAULT_SCOPE);
        TemplateRenderer::getInstance()->display('@oidcsso/provider.html.twig', [
            'scope_options'   => array_values(array_unique(array_merge($scopes, self::declaredScopes()))),
            'selected_scopes' => $scopes,
            'claim_options'   => $options,
            'selected_claims' => $selected,
            'item'         => $this,
            'params'       => $options,
            'has_secret'   => !$this->isNewID($ID) && !empty($this->fields['client_secret']),
            'redirect_uri' => self::getRedirectUri(),
            'post_logout_redirect_uri' => self::getPostLogoutRedirectUri(),
            'rule_criteria' => $criteria,
            'oidc_rules'    => $rules,
            // Aucune règle OIDC active et complète : les utilisateurs ne reçoivent rien par les claims.
            'no_oidc_rule'  => !array_filter($rules, fn ($r) => $r['is_active'] && $r['has_action']),
            'can_see_rules' => (bool) Session::haveRight('rule_ldap', READ),
            'rule_url'      => $GLOBALS['CFG_GLPI']['root_doc'] . '/front/ruleright.form.php?id=',
        ]);
        return true;
    }

    /**
     * Découpe des scopes saisis (liste de l'écran ou chaîne séparée par des espaces).
     *
     * @return string[]
     */
    public static function parseScopes(mixed $value): array
    {
        $text = implode(' ', array_filter((array) $value, 'is_scalar'));
        return array_values(array_unique(preg_split('/\s+/', $text, -1, PREG_SPLIT_NO_EMPTY)));
    }

    /** @return string[] Scopes déjà déclarés sur l'ensemble des fournisseurs, proposés à la saisie. */
    private static function declaredScopes(): array
    {
        global $DB;
        $scopes = [];
        foreach ($DB->request(['SELECT' => ['scope'], 'FROM' => self::getTable()]) as $row) {
            $scopes = array_merge($scopes, self::parseScopes($row['scope']));
        }
        return array_values(array_unique($scopes));
    }

    /** URI de retour après déconnexion (RP-Initiated Logout), à déclarer côté OP. */
    public static function getPostLogoutRedirectUri(): string
    {
        global $CFG_GLPI;
        return rtrim($CFG_GLPI['url_base'] ?? '', '/') . '/index.php';
    }

    /**
     * Appelée à chaque requête vers front/logout.php : si l'utilisateur s'est connecté via un OP qui a la déconnexion
     * activée, ferme la session GLPI puis redirige vers l'end_session_endpoint (RP-Initiated Logout).
     * Sans objet (déconnexion GLPI classique) si l'option est désactivée, ou si l'OP ou la découverte échoue.
     */
    public static function logoutRedirect(): void
    {
        $ctx = $_SESSION['oidcsso_logout'] ?? null;
        if (!is_array($ctx) || empty($ctx['provider']) || empty($ctx['id_token'])) {
            return;
        }
        try {
            $provider = new self();
            if (!$provider->getFromDB((int) $ctx['provider']) || empty($provider->fields['logout_enabled'])) {
                return;
            }
            $url = (new Oidc($provider))->buildLogoutUrl((string) $ctx['id_token']);
        } catch (\Throwable $e) {
            \Toolbox::logInFile('oidcsso', 'logout: ' . $e->getMessage() . "\n");
            return;
        }
        if ($url === null) {
            return;
        }
        \Session::cleanOnLogout();
        header('Location: ' . $url);
        exit;
    }

    /** URI de retour à déclarer côté OP. */
    public static function getRedirectUri(): string
    {
        global $CFG_GLPI;
        return rtrim($CFG_GLPI['url_base'] ?? '', '/') . '/plugins/oidcsso/front/callback.php';
    }

    public function prepareInputForAdd($input)
    {
        $input = $this->normalize($input, null);
        if ($input === false) {
            return false;
        }
        if (($input['client_secret'] ?? '') === '') {
            Session::addMessageAfterRedirect(__('The client secret is mandatory.', 'oidcsso'), false, ERROR);
            return false;
        }
        $input['client_secret'] = (new GLPIKey())->encrypt($input['client_secret']);
        return $input;
    }

    public function prepareInputForUpdate($input)
    {
        $input = $this->normalize($input, (int) $input['id']);
        if ($input === false) {
            return false;
        }
        // Secret laissé vide : conservé tel quel.
        if (($input['client_secret'] ?? '') === '') {
            unset($input['client_secret']);
        } else {
            $input['client_secret'] = (new GLPIKey())->encrypt($input['client_secret']);
        }
        return $input;
    }

    /**
     * Synchronise un compte existant avec les attributs OIDC mappés (option « sync_on_login »).
     * Un claim absent ou vide ne vide jamais l'attribut GLPI ; l'identifiant (`name`) n'est pas modifié.
     */
    private static function syncUser(self $provider, \User $user, array $claims): void
    {
        $changes = [];
        foreach (array_keys(self::MAPPING) as $field) {
            if ($field === 'name' || $field === 'email') {
                continue;
            }
            $value = self::mapped($provider, $claims, $field);
            if ($value !== '' && $value !== (string) $user->fields[$field]) {
                $changes[$field] = $value;
            }
        }
        if ($changes) {
            $changes['id'] = $user->getID();
            if (!$user->update($changes)) {
                throw new \RuntimeException('Unable to synchronize the GLPI user.');
            }
        }

        $email = self::mapped($provider, $claims, 'email');
        if ($email !== '' && $provider->fields['map_email'] === 'email' && ($claims['email_verified'] ?? true) === false) {
            $email = '';
        }
        if ($email !== '' && $email !== $user->getDefaultEmail()) {
            global $DB;
            $table = \UserEmail::getTable();
            $DB->update($table, ['is_default' => 0], ['users_id' => $user->getID()]);
            $existing = $DB->request(['FROM' => $table, 'WHERE' => ['users_id' => $user->getID(), 'email' => $email]])->current();
            if ($existing) {
                $DB->update($table, ['is_default' => 1], ['id' => $existing['id']]);
            } else {
                (new \UserEmail())->add(['users_id' => $user->getID(), 'email' => $email, 'is_default' => 1]);
            }
        }
        $user->getFromDB($user->getID());
    }

    /**
     * Valeur d'un attribut GLPI d'après le mapping du fournisseur, convertie au format GLPI.
     * Chaîne vide si le claim est absent ou si la valeur est invalide (l'attribut est alors ignoré).
     */
    private static function mapped(self $provider, array $claims, string $field): string
    {
        $claim = trim((string) ($provider->fields['map_' . $field] ?? ''));
        $value = $claim !== '' ? ($claims[$claim] ?? null) : null;
        if (is_array($value)) {
            $value = reset($value);
        }
        $value = is_scalar($value) ? trim((string) $value) : '';
        return $value === '' ? '' : self::convert($field, $value);
    }

    /** Conversion d'une valeur de claim vers le format attendu par GLPI ('' si invalide). */
    private static function convert(string $field, string $value): string
    {
        global $CFG_GLPI;

        switch ($field) {
            case 'language':
                // « fr », « fr-FR », « fr_fr » -> code de langue GLPI (« fr_FR »)
                $wanted = strtolower(str_replace('-', '_', $value));
                $codes  = array_keys($CFG_GLPI['languages'] ?? []);
                foreach ($codes as $code) {
                    if (strtolower($code) === $wanted) {
                        return $code;
                    }
                }
                foreach ($codes as $code) { // langue seule : « fr » -> « fr_FR » de préférence
                    if (strtolower($code) === $wanted . '_' . $wanted) {
                        return $code;
                    }
                }
                foreach ($codes as $code) {
                    if (str_starts_with(strtolower($code), $wanted . '_')) {
                        return $code;
                    }
                }
                return '';

            case 'timezone':
                foreach (\DateTimeZone::listIdentifiers() as $tz) {
                    if (strcasecmp($tz, $value) === 0) {
                        return $tz;
                    }
                }
                return '';

            case 'begin_date':
            case 'end_date':
                if (ctype_digit($value)) { // horodatage Unix (secondes ou millisecondes)
                    $ts = (int) $value;
                    $ts = $ts > 99999999999 ? intdiv($ts, 1000) : $ts;
                } else {
                    $ts = strtotime($value);
                }
                return $ts === false ? '' : date('Y-m-d H:i:s', $ts);
        }
        return $value;
    }

    /**
     * Un utilisateur sans aucune affectation reçoit le profil par défaut de GLPI (sans lui, la connexion échoue).
     * Affectation de repli : non récursive, et marquée « dynamique / profil par défaut » comme le fait GLPI, pour
     * disparaître dès qu'une règle d'habilitation accorde un droit.
     */
    public static function ensureProfile(\User $user): void
    {
        if (\countElementsInTable(\Profile_User::getTable(), ['users_id' => $user->getID()])) {
            return;
        }
        $default = \getAllDataFromTable(\Profile::getTable(), ['is_default' => 1, 'LIMIT' => 1]);
        if (!$default) {
            throw new \RuntimeException('No default profile defined in GLPI.');
        }
        (new \Profile_User())->add([
            'users_id'           => $user->getID(),
            'profiles_id'        => (int) array_key_first($default),
            'entities_id'        => (int) ($user->fields['entities_id'] ?? 0),
            'is_recursive'       => 0,
            'is_dynamic'         => 1,
            'is_default_profile' => 1,
        ]);
    }

    /**
     * Retrouve l'utilisateur GLPI par son identifiant (attribut mappé sur `name`) ;
     * s'il n'existe pas, le crée à partir des attributs OIDC mappés (profil par défaut de GLPI).
     */
    public static function findOrCreateUser(self $provider, array $claims): \User
    {
        $name = self::mapped($provider, $claims, 'name');
        if ($name === '') {
            throw new \RuntimeException(
                sprintf('Claim "%s" (username) missing from the identity.', $provider->fields['map_name'])
            );
        }

        $user = new \User();
        if ($user->getFromDBbyName($name)) {
            if (!empty($user->fields['is_deleted'])) {
                // Un compte mis à la corbeille est volontairement désactivé : on ne le recrée ni ne le réactive.
                throw new \RuntimeException(sprintf('The GLPI account "%s" is in the trash (purge it to allow a new creation).', $name));
            }
            if (!empty($provider->fields['sync_on_login'])) {
                self::syncUser($provider, $user, $claims);
            }
            // Habilitations : règles d'affectation de GLPI (voir Rights). Elles sont évaluées à chaque connexion (un refus
            // s'applique toujours) et appliquées avec la synchronisation des profils.
            $result = Rights::evaluate($provider, $claims, $name, self::mapped($provider, $claims, 'email'), $user);
            if (!empty($provider->fields['sync_profiles'])) {
                Rights::apply($user, $result, !empty($provider->fields['sync_groups']));
            }
            return $user;
        }

        $input = [
            'name'      => $name,
            'authtype'  => \Auth::EXTERNAL,
            'auths_id'  => 0,
            'is_active' => 1,
        ];
        foreach (array_keys(self::MAPPING) as $field) {
            if ($field === 'name' || $field === 'email') {
                continue;
            }
            $value = self::mapped($provider, $claims, $field);
            if ($value !== '') {
                $input[$field] = $value;
            }
        }

        $email = self::mapped($provider, $claims, 'email');
        // Une adresse que l'OP déclare non vérifiée n'est pas enregistrée.
        if ($email !== '' && $provider->fields['map_email'] === 'email' && ($claims['email_verified'] ?? true) === false) {
            $email = '';
        }
        if ($email !== '') {
            $input['_useremails'] = [-1 => $email];
        }

        // Règles GLPI : évaluées avant la création, pour ne pas créer un compte dont la connexion est refusée.
        $rules = Rights::evaluate($provider, $claims, $name, self::mapped($provider, $claims, 'email'));

        $id = $user->add($input);
        if (!$id) {
            throw new \RuntimeException("Unable to create the GLPI user \"$name\".");
        }
        $user->getFromDB($id);

        // Aucune session authentifiée à ce stade : les affectations viennent des règles, sinon profil par défaut de GLPI.
        Rights::apply($user, $rules, false);
        return $user;
    }

    public static function displayLoginButtons(): void
    {
        global $CFG_GLPI;

        $buttons = '';
        foreach (getAllDataFromTable(self::getTable(), ['is_active' => 1, 'ORDER' => 'name']) as $row) {
            $url = $CFG_GLPI['root_doc'] . '/plugins/oidcsso/front/login.php?id=' . (int) $row['id'];
            if (!empty($_GET['redirect'])) {
                $url .= '&redirect=' . rawurlencode((string) $_GET['redirect']);
            }
            $buttons .= '<a class="btn btn-primary w-100 mb-2" href="' . htmlspecialchars($url) . '">'
                . '<i class="ti ti-shield-lock me-1"></i>'
                . sprintf(__s('Sign in with %s', 'oidcsso'), htmlspecialchars($row['name']))
                . '</a>';
        }
        if ($buttons === '') {
            return; // aucun fournisseur actif : pas de bloc
        }

        // GLPI place ce contenu dans une colonne « col-auto » à côté du formulaire. La règle ci-dessous la fait occuper
        // toute la ligne pour que le bloc passe toujours sous le formulaire login / mot de passe.
        // Même structure et même largeur de colonne (col-md-5 ≈ 21.4rem) que ce formulaire.
        // Comme col-md-5 : pleine largeur sur petit écran, 21.4rem à partir de 768 px.
        echo '<style>.col-auto:has(> .oidcsso-login-providers){flex:0 0 100%;width:100%}'
            . '.oidcsso-login-providers{width:100%}'
            . '@media(min-width:768px){.oidcsso-login-providers{width:21.4rem}}</style>'
            . '<div class="oidcsso-login-providers mx-auto mt-4">'
            . '<div class="card-header mb-4"><h2 class="mx-auto">'
            . __s('Sign in with an external provider', 'oidcsso') . '</h2></div>'
            . $buttons
            . '</div>';
    }

    /** Secret en clair (déchiffré), pour le flux OIDC. */
    public function getClientSecret(): string
    {
        return (string) (new GLPIKey())->decrypt($this->fields['client_secret'] ?? '');
    }

    /**
     * Valide et normalise la saisie. Retourne false (avec message) si invalide.
     */
    private function normalize(array $input, ?int $selfId): array|false
    {
        $errors = [];

        foreach (array_keys(self::MAPPING) as $f) {
            $k = 'map_' . $f;
            if (!array_key_exists($k, $input)) {
                if ($f === 'name' && $selfId === null) {
                    $errors[] = __('The username attribute mapping is mandatory.', 'oidcsso');
                }
                continue;
            }
            $input[$k] = trim((string) $input[$k]);
            if ($f === 'name' && $input[$k] === '') {
                $errors[] = __('The username attribute mapping is mandatory.', 'oidcsso');
            } elseif ($input[$k] !== '' && !preg_match('/^[A-Za-z0-9_.:\/-]+$/', $input[$k])) {
                $errors[] = sprintf(__('Invalid claim name: %s', 'oidcsso'), $input[$k]);
            }
        }

        // Le formulaire envoie une liste (saisie par étiquettes) ; une chaîne « a, b » reste acceptée (API).
        if (isset($input['rule_claims_submitted'])) {
            $input['rule_claims'] = (array) ($input['rule_claims'] ?? []);
            unset($input['rule_claims_submitted']);
        }
        if (isset($input['rule_claims'])) {
            $claims = Rights::parseClaims(implode(',', array_filter((array) $input['rule_claims'], 'is_scalar')));
            foreach ($claims as $claim) {
                if (!preg_match('/^[A-Za-z0-9_.:\/-]+$/', $claim)) {
                    $errors[] = sprintf(__('Invalid claim name: %s', 'oidcsso'), $claim);
                }
            }
            $input['rule_claims'] = implode(', ', $claims);
            if (strlen($input['rule_claims']) > 255) {
                $errors[] = __('Too many claims: shorten the list (255 characters maximum).', 'oidcsso');
            }
        }

        foreach (['name', 'issuer', 'client_id'] as $f) {
            if (array_key_exists($f, $input)) {
                $input[$f] = trim((string) $input[$f]);
                if ($input[$f] === '') {
                    $errors[] = sprintf(__('The field "%s" is mandatory.', 'oidcsso'), $f);
                }
            } elseif ($selfId === null) {
                $errors[] = sprintf(__('The field "%s" is mandatory.', 'oidcsso'), $f);
            }
        }

        if (isset($input['issuer'])) {
            $input['issuer'] = rtrim($input['issuer'], '/');
            if (str_ends_with($input['issuer'], '/.well-known/openid-configuration')) {
                $errors[] = __('Enter the issuer, not the discovery URL (without /.well-known/openid-configuration).', 'oidcsso');
            }
            $parts = parse_url($input['issuer']);
            $ok = $parts !== false
                && isset($parts['host'], $parts['scheme'])
                && ($parts['scheme'] === 'https'
                    || ($parts['scheme'] === 'http' && in_array($parts['host'], ['localhost', '127.0.0.1'], true)))
                && !isset($parts['query'], $parts['fragment']);
            if (!$ok) {
                $errors[] = __('The issuer must be an HTTPS URL without query or fragment.', 'oidcsso');
            }
        }

        // Le formulaire envoie une liste (saisie par étiquettes) ; une chaîne « a b » reste acceptée (API).
        if (isset($input['scope_submitted'])) {
            $input['scope'] = (array) ($input['scope'] ?? []);
            unset($input['scope_submitted']);
        }
        if (isset($input['scope'])) {
            $scopes = self::parseScopes($input['scope']);
            foreach ($scopes as $scope) {
                // Caractères autorisés dans un scope (RFC 6749 §3.3).
                if (!preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/', $scope)) {
                    $errors[] = sprintf(__('Invalid scope: %s', 'oidcsso'), $scope);
                }
            }
            if (!in_array('openid', $scopes, true)) {
                array_unshift($scopes, 'openid'); // le scope « openid » est obligatoire (OIDC Core §3.1.2.1)
            }
            $input['scope'] = implode(' ', array_unique($scopes));
            if (strlen($input['scope']) > 255) {
                $errors[] = __('Too many scopes: shorten the list (255 characters maximum).', 'oidcsso');
            }
        }

        // Unicité (issuer, client_id) : message clair plutôt qu'une erreur SQL.
        $issuer   = $input['issuer']    ?? ($selfId !== null ? $this->fields['issuer']    ?? null : null);
        $clientId = $input['client_id'] ?? ($selfId !== null ? $this->fields['client_id'] ?? null : null);
        if ($issuer !== null && $clientId !== null && !$errors) {
            $criteria = ['issuer' => $issuer, 'client_id' => $clientId];
            if ($selfId !== null) {
                $criteria['NOT'] = ['id' => $selfId];
            }
            if (countElementsInTable(self::getTable(), $criteria) > 0) {
                $errors[] = __('A provider with the same issuer and client ID already exists.', 'oidcsso');
            }
        }

        if ($errors) {
            foreach ($errors as $e) {
                Session::addMessageAfterRedirect($e, false, ERROR);
            }
            return false;
        }
        return $input;
    }

    public static function install(\Migration $migration): void
    {
        global $DB;

        $table = self::getTable();
        if ($DB->tableExists($table)) {
            self::upgrade($table);
            return;
        }
        $charset   = \DBConnection::getDefaultCharset();
        $collation = \DBConnection::getDefaultCollation();
        $keySign   = \DBConnection::getDefaultPrimaryKeySignOption();

        $DB->doQuery("CREATE TABLE `$table` (
            `id` int {$keySign} NOT NULL AUTO_INCREMENT,
            `name` varchar(255) NOT NULL,
            `issuer` varchar(255) NOT NULL,
            `client_id` varchar(255) NOT NULL,
            `client_secret` text,
            `scope` varchar(255) NOT NULL DEFAULT 'openid profile email',
            `map_name` varchar(64) NOT NULL DEFAULT 'login',
            `map_realname` varchar(64) NOT NULL DEFAULT 'family_name',
            `map_firstname` varchar(64) NOT NULL DEFAULT 'given_name',
            `map_email` varchar(64) NOT NULL DEFAULT 'email',
            `map_phone` varchar(64) NOT NULL DEFAULT 'phone_number',
            `map_mobile` varchar(64) NOT NULL DEFAULT '',
            `map_registration_number` varchar(64) NOT NULL DEFAULT 'employee_number',
            `map_phone2` varchar(64) NOT NULL DEFAULT '',
            `map_nickname` varchar(64) NOT NULL DEFAULT '',
            `map_language` varchar(64) NOT NULL DEFAULT '',
            `map_timezone` varchar(64) NOT NULL DEFAULT '',
            `map_begin_date` varchar(64) NOT NULL DEFAULT '',
            `map_end_date` varchar(64) NOT NULL DEFAULT '',
            `verify_signature` tinyint NOT NULL DEFAULT 0,
            `logout_enabled` tinyint NOT NULL DEFAULT 0,
            `sync_on_login` tinyint NOT NULL DEFAULT 0,
            `sync_profiles` tinyint NOT NULL DEFAULT 0,
            `sync_groups` tinyint NOT NULL DEFAULT 0,
            `rule_claims` varchar(255) NOT NULL DEFAULT '',
            `is_active` tinyint NOT NULL DEFAULT 1,
            `date_creation` timestamp NULL DEFAULT NULL,
            `date_mod` timestamp NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `issuer_client` (`issuer`, `client_id`),
            KEY `is_active` (`is_active`)
        ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC");
    }

    /** Migration d'une table antérieure : `user_claim` devient `map_name`, ajout des autres colonnes de mapping. */
    private static function upgrade(string $table): void
    {
        global $DB;

        if (!$DB->fieldExists($table, 'map_name')) {
            if ($DB->fieldExists($table, 'user_claim')) {
                $DB->doQuery("ALTER TABLE `$table` CHANGE `user_claim` `map_name` varchar(64) NOT NULL DEFAULT 'login'");
            } else {
                $DB->doQuery("ALTER TABLE `$table` ADD `map_name` varchar(64) NOT NULL DEFAULT 'login'");
            }
        }
        if (!$DB->fieldExists($table, 'sync_on_login')) {
            $DB->doQuery("ALTER TABLE `$table` ADD `sync_on_login` tinyint NOT NULL DEFAULT 0");
        }
        if (!$DB->fieldExists($table, 'verify_signature')) {
            $DB->doQuery("ALTER TABLE `$table` ADD `verify_signature` tinyint NOT NULL DEFAULT 0");
        }
        if (!$DB->fieldExists($table, 'logout_enabled')) {
            $DB->doQuery("ALTER TABLE `$table` ADD `logout_enabled` tinyint NOT NULL DEFAULT 0");
        }
        if (!$DB->fieldExists($table, 'sync_profiles')) {
            $DB->doQuery("ALTER TABLE `$table` ADD `sync_profiles` tinyint NOT NULL DEFAULT 0");
            // Auparavant, la synchronisation des profils était liée à celle des attributs : comportement conservé.
            $DB->doQuery("UPDATE `$table` SET `sync_profiles` = `sync_on_login`");
        }
        // Les colonnes des anciens tableaux du plugin (map_roles, role_rules, map_groups, group_rules, map_entities,
        // entity_rules, rights_mode, sync_entity) ne sont plus utilisées ; elles sont laissées en place, sans les lire.
        foreach (['sync_groups' => 'tinyint NOT NULL DEFAULT 0', 'rule_claims' => "varchar(255) NOT NULL DEFAULT ''"] as $col => $def) {
            if (!$DB->fieldExists($table, $col)) {
                $DB->doQuery("ALTER TABLE `$table` ADD `$col` $def");
            }
        }
        foreach (self::MAPPING_DEFAULTS as $field => $default) {
            if ($field !== 'name' && !$DB->fieldExists($table, 'map_' . $field)) {
                $DB->doQuery("ALTER TABLE `$table` ADD `map_$field` varchar(64) NOT NULL DEFAULT '$default'");
            }
        }
    }

    public static function uninstall(): void
    {
        global $DB;
        $DB->doQuery('DROP TABLE IF EXISTS `' . self::getTable() . '`');
    }
}
