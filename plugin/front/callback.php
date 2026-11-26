<?php

/**
 *  @package    oidcsso
 *  @version    dev
 *  @author
 *  @copyright  Copyright (c) 2026
 *  @license    Usage interne
 */

use Glpi\Event;
use GlpiPlugin\Oidcsso\Oidc;
use GlpiPlugin\Oidcsso\Provider;

include '../../../inc/includes.php';

global $CFG_GLPI;

try {
    $result = Oidc::handleCallback($_GET);
    $user   = Provider::findOrCreateUser($result['provider'], $result['claims']);

    $auth                = new Auth();
    $auth->user          = $user;
    $auth->auth_succeded = true;
    $auth->extauth       = 1;
    $auth->user_present  = 1;
    Session::init($auth);

    // Contexte de la déconnexion unique (RP-Initiated Logout), lu par Provider::logoutRedirect().
    $_SESSION['oidcsso_logout'] = ['provider' => (int) $result['provider']->getID(), 'id_token' => (string) $result['id_token']];

    if (!Session::getLoginUserID()) {
        throw new RuntimeException('The GLPI account is inactive or has no profile.');
    }
    Event::log(0, 'system', 3, 'login', sprintf(
        '%1$s logged in with OIDC (%2$s)',
        $user->fields['name'],
        $result['provider']->fields['name']
    ));
    // Le cookie de session GLPI est SameSite=Strict (conservé tel quel) : une redirection HTTP 302 depuis cette page,
    // atteinte depuis l'OP donc inter-sites, ne le transmettrait pas et GLPI répondrait « session expirée ». Une page
    // intermédiaire avec redirection côté navigateur lance une navigation intra-site, qui renvoie le cookie.
    $target = (string) $result['redirect'];
    if ($target === '' || !str_starts_with($target, '/') || str_starts_with($target, '//') || str_contains($target, '\\')) {
        $target = $CFG_GLPI['root_doc'] . '/';
    }
    $target = htmlspecialchars($target, ENT_QUOTES);
    header('Content-Type: text/html; charset=UTF-8');
    header('Refresh: 0; url=' . $target);
    echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=' . $target . '">'
        . '<title>GLPI</title>'
        // Lien de secours masqué : il n'apparaît que si la redirection automatique ne s'est pas faite au bout de 3 s.
        . '<style>p{opacity:0;animation:s 0s 3s forwards;font-family:sans-serif;text-align:center;margin-top:4rem}@keyframes s{to{opacity:1}}</style>'
        . '</head><body><p><a href="' . $target . '">'
        . __s('Continue', 'oidcsso') . '</a></p></body></html>';
    exit;
} catch (\Glpi\Exception\RedirectException $e) {
    throw $e; // Html::redirect() lève cette exception : à laisser remonter
} catch (Throwable $e) {
    Toolbox::logInFile('oidcsso', 'callback: ' . $e->getMessage() . "\n");
    Html::nullHeader('Login', $CFG_GLPI['root_doc'] . '/index.php');
    echo '<div class="container-tight py-6 text-center"><div class="alert alert-danger">'
        . __s('Single sign-on failed.', 'oidcsso')
        . '</div><a href="' . $CFG_GLPI['root_doc'] . '/index.php">' . __s('Back to the login page', 'oidcsso') . '</a></div>';
    Html::nullFooter();
}
