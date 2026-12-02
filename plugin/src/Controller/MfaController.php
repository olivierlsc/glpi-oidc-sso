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

namespace GlpiPlugin\Oidcsso\Controller;

use Glpi\Controller\AbstractController;
use Glpi\Http\Firewall;
use Glpi\Security\Attribute\SecurityStrategy;
use GlpiPlugin\Oidcsso\Http\Pages;
use GlpiPlugin\Oidcsso\Identity\Exception\MfaFailedException;
use GlpiPlugin\Oidcsso\Identity\LoginService;
use GlpiPlugin\Oidcsso\Identity\LoginStep;
use GlpiPlugin\Oidcsso\Identity\PendingLogin;
use GlpiPlugin\Oidcsso\Services;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * GLPI second factor asked after the provider sign-in (ADR 006). The forms carry no "redirect"
 * field: the final target is the one kept in the pending login (architecture §6).
 */
final class MfaController extends AbstractController
{
    #[Route(path: '/mfa', name: 'mfa_prompt', methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function prompt(): Response
    {
        if (!Services::loginService()->hasPendingLogin()) {
            return Pages::fromException(new MfaFailedException(MfaFailedException::REASON_NO_PENDING_LOGIN));
        }

        return $this->promptPage(false, false);
    }

    #[Route(path: '/mfa', name: 'mfa_verify', methods: ['POST'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function verify(Request $request): Response
    {
        $form = $request->request->all();
        try {
            $outcome = Services::loginService()->completeMfa(self::code($form, 'totp_code'), self::code($form, 'backup_code'));
        } catch (MfaFailedException $e) {
            return match ($e->reason()) {
                MfaFailedException::REASON_INVALID_CODE => $this->promptPage(true, false),
                MfaFailedException::REASON_RATE_LIMITED => $this->promptPage(false, true),
                default                                 => Pages::fromException($e),
            };
        } catch (\Throwable $e) {
            return Pages::fromException($e);
        }

        if ($outcome->step !== LoginStep::Done) {
            return Pages::error('internal_error', 500);
        }

        // Outside the try: the core answers with a RedirectException.
        Services::compat()->redirectAfterLogin($outcome->returnTo);
    }

    #[Route(path: '/mfa/cancel', name: 'mfa_cancel', methods: ['POST'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function cancel(): Response
    {
        Services::loginService()->cancelPendingLogin();

        return new RedirectResponse(Pages::localLoginUrl());
    }

    private function promptPage(bool $failed, bool $rateLimited): Response
    {
        return Pages::noStore($this->render('@oidcsso/mfa_prompt.html.twig', [
            'provider_name' => self::pendingProviderName(),
            'verify_url'    => Pages::url('mfa'),
            'cancel_url'    => Pages::url('mfa/cancel'),
            'csrf_token'    => Services::compat()->csrfToken(),
            'failed'        => $failed,
            'rate_limited'  => $rateLimited,
        ]));
    }

    /** Name of the provider the pending login comes from; empty when it cannot be read. */
    private static function pendingProviderName(): string
    {
        try {
            $data = $_SESSION[LoginService::PENDING_SESSION_KEY] ?? null;
            if (!is_array($data)) {
                return '';
            }

            return Services::policies()->get(PendingLogin::fromArray($data)->identity->providerId)->providerName;
        } catch (\Throwable) {
            return '';
        }
    }

    /**
     * A posted code as a string, or null when absent, empty or not a string.
     *
     * @param array<mixed> $form
     */
    private static function code(array $form, string $name): ?string
    {
        $value = $form[$name] ?? null;

        return is_string($value) && trim($value) !== '' ? $value : null;
    }
}
