<?php

/**
 * Server constants of the test stack (docker-compose.yml, profile "e2e"). Never use in production.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// The test identity provider is served over plain HTTP inside the compose network (ADR 002).
define('PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP', true);
