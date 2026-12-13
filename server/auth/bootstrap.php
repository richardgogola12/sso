<?php
declare(strict_types=1);

define('SSO_ROOT', __DIR__);

if (!is_file(SSO_ROOT . '/config.php')) {
    http_response_code(500);
    exit('Chýba config.php – skopíruj config.example.php a doplň údaje.');
}

$GLOBALS['SSO_CONFIG'] = require SSO_ROOT . '/config.php';

require_once SSO_ROOT . '/lib/Db.php';
require_once SSO_ROOT . '/lib/Util.php';
require_once SSO_ROOT . '/lib/Jwt.php';
require_once SSO_ROOT . '/lib/Cbor.php';
require_once SSO_ROOT . '/lib/WebAuthn.php';
require_once SSO_ROOT . '/lib/Auth.php';
require_once SSO_ROOT . '/lib/View.php';

date_default_timezone_set('Europe/Bratislava');

function cfg(string $key, $default = null)
{
    $c = $GLOBALS['SSO_CONFIG'];
    foreach (explode('.', $key) as $k) {
        if (!is_array($c) || !array_key_exists($k, $c)) {
            return $default;
        }
        $c = $c[$k];
    }
    return $c;
}

function base_url(string $path = ''): string
{
    return rtrim(cfg('public_origin'), '/') . rtrim(cfg('base_path', '/auth'), '/') . '/' . ltrim($path, '/');
}

function base_path(string $path = ''): string
{
    return rtrim(cfg('base_path', '/auth'), '/') . '/' . ltrim($path, '/');
}

// Session iba pre auth – vlastný názov a cesta, aby sa nebila s inými appkami na hostingu.
if (PHP_SAPI !== 'cli' && session_status() === PHP_SESSION_NONE && !defined('SSO_NO_SESSION')) {
    $secure = str_starts_with((string) cfg('public_origin'), 'https://');
    session_name('SSO_AUTH_SID');
    session_set_cookie_params([
        'lifetime' => 86400 * (int) cfg('session_days', 30),
        'path'     => rtrim(cfg('base_path', '/auth'), '/') . '/',
        'secure'   => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    ini_set('session.gc_maxlifetime', (string) (86400 * (int) cfg('session_days', 30)));
    // Vlastný priečinok na session súbory – zdieľaný /tmp na hostingu by ich mazal skôr.
    $sessDir = SSO_ROOT . '/data/sessions';
    if (!is_dir($sessDir)) {
        @mkdir($sessDir, 0700, true);
        @file_put_contents(SSO_ROOT . '/data/.htaccess', "<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Deny from all\n</IfModule>\n");
    }
    if (is_dir($sessDir) && is_writable($sessDir)) {
        session_save_path($sessDir);
    }
    ini_set('session.use_strict_mode', '1');
    session_start();
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
}
