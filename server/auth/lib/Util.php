<?php
declare(strict_types=1);

function b64u_enc(string $bin): string
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function b64u_dec(string $s): string
{
    $s = strtr($s, '-_', '+/');
    $pad = strlen($s) % 4;
    if ($pad) {
        $s .= str_repeat('=', 4 - $pad);
    }
    $out = base64_decode($s, true);
    if ($out === false) {
        throw new RuntimeException('Neplatné base64url dáta.');
    }
    return $out;
}

function random_token(int $bytes = 32): string
{
    return b64u_enc(random_bytes($bytes));
}

function h(?string $s): string
{
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
}

function utc_now(int $plusSeconds = 0): string
{
    return gmdate('Y-m-d H:i:s', time() + $plusSeconds);
}

function local_time(?string $utc): string
{
    if (!$utc) {
        return '–';
    }
    $d = new DateTime($utc, new DateTimeZone('UTC'));
    $d->setTimezone(new DateTimeZone('Europe/Bratislava'));
    return $d->format('d.m.Y H:i');
}

function client_ip(): string
{
    return substr((string) ($_SERVER['REMOTE_ADDR'] ?? ''), 0, 45);
}

function user_agent(): string
{
    return substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
}

function redirect(string $url): never
{
    header('Location: ' . $url, true, 302);
    exit;
}

function json_out($data, int $code = 200): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function json_in(): array
{
    $raw = file_get_contents('php://input') ?: '';
    $data = json_decode($raw, true);
    return is_array($data) ? $data : [];
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = random_token(24);
    }
    return $_SESSION['csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf" value="' . h(csrf_token()) . '">';
}

function csrf_check(?string $token = null): void
{
    $token ??= $_POST['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    if (!is_string($token) || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $token)) {
        http_response_code(403);
        exit('Neplatný bezpečnostný token formulára. Obnov stránku a skús znova.');
    }
}

function flash(?string $msg = null, string $type = 'success'): ?array
{
    if ($msg !== null) {
        $_SESSION['flash'] = ['msg' => $msg, 'type' => $type];
        return null;
    }
    $f = $_SESSION['flash'] ?? null;
    unset($_SESSION['flash']);
    return $f;
}

/** Bezpečný návrat iba na stránky v rámci auth. */
function safe_local_path(?string $p): ?string
{
    if (!is_string($p) || $p === '') {
        return null;
    }
    $base = rtrim(cfg('base_path', '/auth'), '/') . '/';
    if (!str_starts_with($p, $base) || str_contains($p, "\n") || str_contains($p, "\r") || str_contains($p, '\\')) {
        return null;
    }
    return $p;
}

function post(string $key): string
{
    $v = $_POST[$key] ?? '';
    return is_string($v) ? $v : '';
}
