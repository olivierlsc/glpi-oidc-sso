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

/**
 * Router of the local test server ("php -S 127.0.0.1:<port> http_router.php"). Test fixture only.
 */
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$port = (int) $_SERVER['SERVER_PORT'];
$to   = static function (string $location, int $code = 302): void {
    header('Location: ' . $location, true, $code);
};

switch ($path) {
    case '/echo':
        header('Content-Type: application/json');
        header('X-Mixed-Case: yes');
        echo json_encode([
            'method'        => $_SERVER['REQUEST_METHOD'],
            'authorization' => $_SERVER['HTTP_AUTHORIZATION'] ?? null,
            'cookie'        => $_SERVER['HTTP_COOKIE'] ?? null,
            'referer'       => $_SERVER['HTTP_REFERER'] ?? null,
            'content_type'  => $_SERVER['CONTENT_TYPE'] ?? null,
            'post'          => $_POST,
        ]);
        break;
    case '/status':
        http_response_code((int) $_GET['code']);
        echo '{"error":"x"}';
        break;
    case '/redirect':
        $n = (int) $_GET['n'];
        $to($n > 1 ? '/redirect?n=' . ($n - 1) : '/echo', (int) ($_GET['code'] ?? 302));
        break;
    case '/cross-host':
        $to('http://localhost:' . $port . '/echo');
        break;
    case '/scheme-change':
        $to('https://127.0.0.1:' . $port . '/echo');
        break;
    case '/ftp':
        $to('ftp://127.0.0.1/file');
        break;
    case '/no-location':
        http_response_code(302);
        echo 'moved';
        break;
    case '/bad-location':
        $to('http://:80:x');
        break;
    case '/size':
        echo str_repeat('a', (int) $_GET['bytes']);
        break;
    case '/chunked':
        // No Content-Length: the limit can only be applied while reading.
        for ($i = 0; $i < 40; $i++) {
            echo str_repeat('a', 65536);
            if (ob_get_level() > 0) {
                ob_flush();
            }
            flush();
        }
        break;
    case '/gzip':
        // A few kilobytes on the wire, 3 MB once decoded.
        header('Content-Encoding: gzip');
        echo gzencode(str_repeat('a', 3000000));
        break;
    case '/big-redirect':
        $to('/size?bytes=700000');
        echo str_repeat('a', 700000);
        break;
    case '/slow':
        sleep(12);
        echo 'late';
        break;
    case '/slow-chain':
        // Each hop is shorter than the total timeout, the three together are not.
        sleep(4);
        $n = (int) $_GET['n'];
        $to($n > 1 ? '/slow-chain?n=' . ($n - 1) : '/echo');
        break;
    default:
        http_response_code(404);
}
