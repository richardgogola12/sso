<?php
declare(strict_types=1);

/**
 * Vstupný bod pre appky.
 *  Web:    authorize.php?client_id=cloud&redirect_uri=...&state=...
 *  Mobil:  authorize.php?client_id=cloud&redirect_uri=cloudapp://sso&state=...&response_type=code
 *          &code_challenge=...&code_challenge_method=S256&device=Pixel%207
 */
require __DIR__ . '/bootstrap.php';

function fail(string $msg, ?array $user = null): never
{
    http_response_code(400);
    View::head('Chyba prihlásenia', $user);
    echo '<div class="row justify-content-center"><div class="col-md-6"><div class="alert alert-danger">' . h($msg) . '</div>'
        . '<a href="' . h(base_path('index.php')) . '" class="btn btn-outline-secondary">Späť</a></div></div>';
    View::foot();
    exit;
}

$clientId = (string) ($_GET['client_id'] ?? '');
$redirectUri = (string) ($_GET['redirect_uri'] ?? '');
$state = (string) ($_GET['state'] ?? '');
$responseType = (string) ($_GET['response_type'] ?? 'token');

$app = $clientId !== '' ? Auth::app($clientId) : null;
if (!$app) {
    fail('Neznáma alebo vypnutá aplikácia.');
}
if (!Auth::redirectAllowed($app, $redirectUri)) {
    fail('Adresa návratu (redirect_uri) nie je pre túto appku povolená. Pridaj ju v Administrácii → Aplikácie.');
}
if ($state === '' || strlen($state) > 200) {
    fail('Chýba parameter state.');
}

$user = Auth::user();
if (!$user) {
    redirect(base_path('index.php') . '?continue=' . urlencode((string) $_SERVER['REQUEST_URI']) . '&app=' . urlencode($app['name']));
}

$role = Auth::roleIn($user, $app);
if ($role === null) {
    fail('Účet „' . $user['username'] . '“ nemá prístup do aplikácie ' . $app['name'] . '. Požiadaj administrátora o prístup.', $user);
}

$sep = str_contains($redirectUri, '?') ? '&' : '?';

if ($responseType === 'code') {
    $challenge = (string) ($_GET['code_challenge'] ?? '');
    if (($_GET['code_challenge_method'] ?? '') !== 'S256' || !preg_match('/^[A-Za-z0-9_-]{43,128}$/', $challenge)) {
        fail('Mobilné prihlásenie vyžaduje PKCE (S256).', $user);
    }
    $device = mb_substr(trim((string) ($_GET['device'] ?? 'Mobil')), 0, 120);
    $code = Auth::createCode($user, $app, $user['session_id'], $redirectUri, $challenge, $device);
    redirect($redirectUri . $sep . http_build_query(['code' => $code, 'state' => $state]));
}

// Web: krátko platný podpísaný token priamo v adrese návratu.
$claims = Auth::claims($user, $app, $user['session_id'], $role) + [
    'typ'   => 'id',
    'nonce' => $state,
    'exp'   => time() + 120,
];
$token = Jwt::encode($claims, $app['secret']);
redirect($redirectUri . $sep . http_build_query(['sso_token' => $token, 'state' => $state]));
