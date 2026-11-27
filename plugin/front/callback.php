<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

use Glpi\Event;
use GlpiPlugin\Oidcsso\Oidc;
use GlpiPlugin\Oidcsso\Provider;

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

    // Context of the single logout (RP-Initiated Logout), read by Provider::logoutRedirect().
    $_SESSION['oidcsso_logout'] = ['provider' => (int) $result['provider']->getID(), 'id_token' => (string) $result['id_token']];

    if (!Session::getLoginUserID()) {
        throw new RuntimeException('The GLPI account is inactive or has no profile.');
    }
    Event::log(0, 'system', 3, 'login', sprintf(
        '%1$s logged in with OIDC (%2$s)',
        $user->fields['name'],
        $result['provider']->fields['name']
    ));
    // The GLPI session cookie may be SameSite=Strict (kept as is): an HTTP 302 from this page, reached from the
    // provider and therefore cross-site, would not send it and GLPI would answer "session expired". An intermediate
    // page with a browser-side redirection starts a same-site navigation, which sends the cookie.
    $target = (string) $result['redirect'];
    if ($target === '' || !str_starts_with($target, '/') || str_starts_with($target, '//') || str_contains($target, '\\')) {
        $target = $CFG_GLPI['root_doc'] . '/';
    }
    $target = htmlspecialchars($target, ENT_QUOTES);
    header('Content-Type: text/html; charset=UTF-8');
    header('Refresh: 0; url=' . $target);
    echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=' . $target . '">'
        . '<title>GLPI</title>'
        // Hidden fallback link: it only shows up when the automatic redirection has not happened after 3 s.
        . '<style>p{opacity:0;animation:s 0s 3s forwards;font-family:sans-serif;text-align:center;margin-top:4rem}@keyframes s{to{opacity:1}}</style>'
        . '</head><body><p><a href="' . $target . '">'
        . __s('Continue', 'oidcsso') . '</a></p></body></html>';
} catch (\Glpi\Exception\RedirectException $e) {
    throw $e; // thrown by Html::redirect(): let it propagate
} catch (Throwable $e) {
    Toolbox::logInFile('oidcsso', 'callback: ' . $e->getMessage() . "\n");
    Html::nullHeader('Login', $CFG_GLPI['root_doc'] . '/index.php');
    echo '<div class="container-tight py-6 text-center"><div class="alert alert-danger">'
        . __s('Single sign-on failed.', 'oidcsso')
        . '</div><a href="' . $CFG_GLPI['root_doc'] . '/index.php">' . __s('Back to the login page', 'oidcsso') . '</a></div>';
    Html::nullFooter();
}
