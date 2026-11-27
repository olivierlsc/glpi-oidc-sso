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

namespace GlpiPlugin\Oidcsso\Compat;

/*
 * Parent class of the Provider model: defines ProviderBase as an alias of the class matching the
 * running GLPI.
 *
 * A redeclared static property must have exactly the type of the parent one: GLPI 11 declares
 * $rightname without a type, GLPI 12 as a string. No single declaration works on both.
 */
class_alias(
    (new \ReflectionProperty(\CommonGLPI::class, 'rightname'))->hasType()
        ? TypedRightnameItem::class
        : UntypedRightnameItem::class,
    __NAMESPACE__ . '\\ProviderBase',
);
