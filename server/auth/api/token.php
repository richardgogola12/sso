<?php
declare(strict_types=1);

/**
 * Token endpoint pre mobilné appky (POST, application/x-www-form-urlencoded alebo JSON).
 *   grant_type=authorization_code  client_id, code, code_verifier, redirect_uri
 *   grant_type=refresh_token       client_id, refresh_token
 *   grant_type=revoke              client_id, refresh_token   (odhlásenie zariadenia)
 */
define('SSO_NO_SESSION', true);
require dirname(__DIR__) . '/bootstrap.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    json_out(['error' => 'method_not_allowed'], 405);
}
$in = $_POST ?: json_in();
$grant = (string) ($in['grant_type'] ?? '');
$app = Auth::app((string) ($in['client_id'] ?? ''));
if (!$app) {
    json_out(['error' => 'invalid_client'], 401);
}

$loadUser = function (int $id): array {
    $u = Db::one('SELECT * FROM sso_users WHERE id = ? AND is_active = 1', [$id]);
    if (!$u) {
        json_out(['error' => 'invalid_grant', 'error_description' => 'Účet je vypnutý.'], 400);
    }
    return $u;
};

if ($grant === 'authorization_code') {
    $code = (string) ($in['code'] ?? '');
    $verifier = (string) ($in['code_verifier'] ?? '');
    $pdo = Db::pdo();
    $pdo->beginTransaction();
    $row = Db::one('SELECT * FROM sso_codes WHERE code_hash = ? FOR UPDATE', [hash('sha256', $code)]);
    if (!$row || (int) $row['used'] || (int) $row['app_id'] !== (int) $app['id']
        || strtotime($row['expires_at'] . ' UTC') < time()) {
        $pdo->rollBack();
        json_out(['error' => 'invalid_grant', 'error_description' => 'Kód je neplatný alebo vypršal.'], 400);
    }
    Db::run('UPDATE sso_codes SET used = 1 WHERE code_hash = ?', [$row['code_hash']]);
    $pdo->commit();

    if (!hash_equals($row['redirect_uri'], (string) ($in['redirect_uri'] ?? ''))) {
        json_out(['error' => 'invalid_grant', 'error_description' => 'redirect_uri nesedí.'], 400);
    }
    if (!hash_equals($row['code_challenge'], b64u_enc(hash('sha256', $verifier, true)))) {
        json_out(['error' => 'invalid_grant', 'error_description' => 'PKCE overenie zlyhalo.'], 400);
    }
    if (!Auth::sessionActive($row['web_session_id'], (int) $row['user_id'])) {
        json_out(['error' => 'invalid_grant', 'error_description' => 'Prihlásenie bolo zrušené.'], 400);
    }
    $user = $loadUser((int) $row['user_id']);
    $role = Auth::roleIn($user, $app);
    if ($role === null) {
        json_out(['error' => 'access_denied'], 403);
    }
    $method = (string) Db::value('SELECT method FROM sso_sessions WHERE id = ?', [$row['web_session_id']]);
    $sid = Auth::startSession((int) $user['id'], $method ?: 'passkey', 'app', $row['device_name']);
    json_out(Auth::issueAppTokens($user, $app, $sid, $role, $row['device_name']));
}

if ($grant === 'refresh_token' || $grant === 'revoke') {
    $hash = hash('sha256', (string) ($in['refresh_token'] ?? ''));
    $rt = Db::one('SELECT * FROM sso_refresh_tokens WHERE token_hash = ? AND app_id = ?', [$hash, $app['id']]);

    if ($grant === 'revoke') {
        if ($rt) {
            Auth::revokeSession($rt['session_id']);
        }
        json_out(['ok' => true]);
    }

    if (!$rt || strtotime($rt['expires_at'] . ' UTC') < time()) {
        json_out(['error' => 'invalid_grant', 'error_description' => 'Prihlásenie vypršalo.'], 400);
    }
    if ((int) $rt['revoked']) {
        // Opätovné použitie starého tokenu = možná krádež → zruš celé zariadenie.
        Auth::revokeSession($rt['session_id']);
        json_out(['error' => 'invalid_grant', 'error_description' => 'Prihlásenie bolo zrušené.'], 400);
    }
    if (!Auth::sessionActive($rt['session_id'], (int) $rt['user_id'])) {
        json_out(['error' => 'invalid_grant', 'error_description' => 'Zariadenie bolo odhlásené.'], 400);
    }
    $user = $loadUser((int) $rt['user_id']);
    $role = Auth::roleIn($user, $app);
    if ($role === null) {
        json_out(['error' => 'access_denied'], 403);
    }
    // Rotácia: starý refresh token zneplatníme, vydáme nový.
    Db::run('UPDATE sso_refresh_tokens SET revoked = 1, last_used_at = UTC_TIMESTAMP() WHERE token_hash = ?', [$hash]);
    Db::run('UPDATE sso_sessions SET last_seen_at = UTC_TIMESTAMP(), ip = ? WHERE id = ?', [client_ip(), $rt['session_id']]);
    json_out(Auth::issueAppTokens($user, $app, $rt['session_id'], $role, $rt['device_name']));
}

json_out(['error' => 'unsupported_grant_type'], 400);
