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
 * TLS listener with a certificate generated at start, signed by no trusted authority.
 * Usage: php tls_server.php <port>. Prints "ready" once listening. Test fixture only.
 */
$key  = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$csr  = openssl_csr_new(['commonName' => '127.0.0.1'], $key);
$cert = openssl_csr_sign($csr, null, $key, 1);
openssl_x509_export($cert, $certPem);
openssl_pkey_export($key, $keyPem);

$file = tempnam(sys_get_temp_dir(), 'oidcsso-tls-');
file_put_contents($file, $certPem . $keyPem);
$context = stream_context_create(['ssl' => ['local_cert' => $file]]);
$server  = stream_socket_server('tls://127.0.0.1:' . (int) $argv[1], $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
if ($server === false) {
    unlink($file);
    exit(1);
}
echo "ready\n";

// One handshake is enough; the key file is removed as soon as it has been read.
$connection = @stream_socket_accept($server, 30);
unlink($file);
if ($connection !== false) {
    fclose($connection);
}
