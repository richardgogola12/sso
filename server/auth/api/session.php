<?php
declare(strict_types=1);

/**
 * Kontrola zo servera appky: je SSO prihlásenie stále platné? (globálne odhlásenie, zmena roly)
 * POST client_id, sid, sub, ts, sig = HMAC-SHA256(client_secret, "client_id|sid|sub|ts")
 */
define('SSO_NO_SESSION', true);
require dirname(__DIR__) . '/bootstrap.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    json_out(['error' => 'method_not_allowed'], 405);
}
$in = $_POST ?: json_in();
$app = Auth::app((string) ($in['client_id'] ?? ''));
$sid = (string) ($in['sid'] ?? '');
$sub = (string) ($in['sub'] ?? '');
$ts = (int) ($in['ts'] ?? 0);
if (!$app || abs(time() - $ts) > 300) {
    json_out(['error' => 'invalid_request'], 400);
}
$expected = hash_hmac('sha256', "{$app['client_id']}|$sid|$sub|$ts", $app['secret']);
if (!hash_equals($expected, (string) ($in['sig'] ?? ''))) {
    json_out(['error' => 'invalid_signature'], 401);
}
if (!Auth::sessionActive($sid, (int) $sub)) {
    json_out(['active' => false]);
}
$user = Db::one('SELECT * FROM sso_users WHERE id = ?', [(int) $sub]);
$role = $user ? Auth::roleIn($user, $app) : null;
if ($role === null) {
    json_out(['active' => false, 'reason' => 'no_access']);
}
json_out([
    'active' => true,
    'role'   => $role,
    'name'   => $user['display_name'] ?: $user['username'],
    'email'  => $user['email'],
]);
