<?php
declare(strict_types=1);

/**
 * SsoClient – napojenie PHP appky na spoločné prihlásenie (SSO).
 * Jeden súbor, bez Composera. Skopíruj do appky a zavolaj SsoClient::init([...]).
 *
 *   require __DIR__ . '/lib/sso_client.php';
 *   SsoClient::init([
 *       'auth_url'      => 'https://example.sk/auth',
 *       'client_id'     => 'cloud',
 *       'client_secret' => '...',                                  // z Administrácia → Aplikácie
 *       'callback_url'  => 'https://example.sk/cloud/sso_callback.php',
 *       'session_name'  => 'CLOUD_SID',                            // unikátne pre každú appku
 *   ]);
 *   $user = SsoClient::requireLogin();   // ['id','username','name','email','role']
 *
 * sso_callback.php appky obsahuje iba:  SsoClient::handleCallback();
 * API pre mobil:                        $claims = SsoClient::requireBearer();
 */
final class SsoClient
{
    public const VERSION = '1.0.0';

    private static array $c = [];

    public static function init(array $config): void
    {
        foreach (['auth_url', 'client_id', 'client_secret', 'callback_url'] as $k) {
            if (empty($config[$k])) {
                throw new InvalidArgumentException("SsoClient: chýba '$k' v konfigurácii.");
            }
        }
        $cbPath = (string) parse_url($config['callback_url'], PHP_URL_PATH);
        self::$c = $config + [
            'session_name'    => strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $config['client_id'])) . '_SID',
            'cookie_path'     => rtrim(dirname($cbPath), '/') . '/',
            'session_days'    => 30,
            'recheck_minutes' => 5,     // ako často overiť, či sa používateľ neodhlásil inde (0 = nikdy)
            'start_session'   => true,
            'session_save_path' => null, // napr. __DIR__ . '/data/sessions'
            'on_login'        => null,  // function(array $ssoUser): ?string – prihlási používateľa v appke, môže vrátiť adresu návratu
            'on_error'        => null,  // function(string $message): never – vlastná chybová stránka
        ];
        self::$c['auth_url'] = rtrim(self::$c['auth_url'], '/');
        if (self::$c['start_session']) {
            self::startSession();
        }
    }

    // ------------------------------------------------------------------
    //  Session appky (oddelená od ostatných appiek na hostingu)
    // ------------------------------------------------------------------

    public static function startSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        $secure = str_starts_with(self::$c['callback_url'], 'https://');
        session_name(self::$c['session_name']);
        session_set_cookie_params([
            'lifetime' => 86400 * (int) self::$c['session_days'],
            'path'     => self::$c['cookie_path'],
            'secure'   => $secure,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        ini_set('session.gc_maxlifetime', (string) (86400 * (int) self::$c['session_days']));
        ini_set('session.use_strict_mode', '1');
        if (self::$c['session_save_path']) {
            $d = self::$c['session_save_path'];
            if (!is_dir($d)) {
                @mkdir($d, 0700, true);
            }
            session_save_path($d);
        }
        session_start();
    }

    // ------------------------------------------------------------------
    //  Web prihlásenie
    // ------------------------------------------------------------------

    /** Prihlásený používateľ alebo null. */
    public static function user(): ?array
    {
        $u = $_SESSION['sso_user'] ?? null;
        if (!is_array($u)) {
            return null;
        }
        $every = 60 * (int) self::$c['recheck_minutes'];
        if ($every > 0 && time() - (int) ($u['checked_at'] ?? 0) > $every) {
            $u = self::recheck($u);
        }
        return $u ? array_diff_key($u, ['checked_at' => 1, 'sid' => 1]) : null;
    }

    /** Vráti používateľa, alebo presmeruje na prihlásenie (pre AJAX vráti 401 JSON). */
    public static function requireLogin(?string $role = null): array
    {
        $u = self::user();
        if (!$u) {
            if (self::isAjax()) {
                self::json(['error' => 'unauthenticated', 'login_url' => self::$c['callback_url'] . '?login=1'], 401);
            }
            self::login();
        }
        if ($role !== null && !self::hasRole($role, $u)) {
            http_response_code(403);
            if (self::isAjax()) {
                self::json(['error' => 'forbidden'], 403);
            }
            exit('Na túto časť nemáš oprávnenie.');
        }
        return $u;
    }

    public static function hasRole(string $role, ?array $u = null): bool
    {
        $u ??= self::user();
        if (!$u) {
            return false;
        }
        return $u['role'] === $role || $u['role'] === 'admin';
    }

    /** Presmeruje na SSO prihlásenie. $return = kam sa vrátiť po prihlásení (relatívna cesta). */
    public static function login(?string $return = null): never
    {
        $return = self::safeReturn($return ?? ($_SERVER['REQUEST_URI'] ?? '/'));
        $state = rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '=');
        $pending = array_filter(
            (array) ($_SESSION['sso_pending'] ?? []),
            fn ($p) => is_array($p) && time() - (int) $p['t'] < 600
        );
        $pending = array_slice($pending, -4, null, true); // viac kariet naraz
        $pending[$state] = ['ret' => $return, 't' => time()];
        $_SESSION['sso_pending'] = $pending;
        session_write_close();

        self::redirect(self::$c['auth_url'] . '/authorize.php?' . http_build_query([
            'client_id'    => self::$c['client_id'],
            'redirect_uri' => self::$c['callback_url'],
            'state'        => $state,
        ]));
    }

    /** Spracuje návrat zo SSO. Daj do sso_callback.php appky. */
    public static function handleCallback(): never
    {
        if (isset($_GET['login'])) {
            self::login(self::safeReturn((string) ($_GET['return'] ?? '')) ?: self::$c['cookie_path']);
        }
        $state = (string) ($_GET['state'] ?? '');
        $token = (string) ($_GET['sso_token'] ?? '');
        $pending = $_SESSION['sso_pending'][$state] ?? null;

        if (!$pending || time() - (int) $pending['t'] > 600) {
            // Napr. stará záložka – skús prihlásiť znova.
            self::login(self::$c['cookie_path']);
        }
        unset($_SESSION['sso_pending'][$state]);

        $claims = self::decodeJwt($token);
        if (!$claims || ($claims['typ'] ?? '') !== 'id' || ($claims['nonce'] ?? '') !== $state) {
            self::fail('Prihlásenie sa nepodarilo overiť (neplatný token). Skontroluj client_secret v configu appky.');
        }

        session_regenerate_id(true);
        $_SESSION['sso_user'] = [
            'id'         => (int) $claims['sub'],
            'username'   => (string) $claims['usr'],
            'name'       => (string) $claims['name'],
            'email'      => $claims['email'] ?? null,
            'role'       => (string) $claims['role'],
            'sid'        => (string) $claims['sid'],
            'checked_at' => time(),
        ];
        $ret = $pending['ret'] ?: self::$c['cookie_path'];
        if (is_callable(self::$c['on_login'])) {
            $ssoUser = $_SESSION['sso_user'];
            try {
                $r = (self::$c['on_login'])(array_diff_key($ssoUser, ['checked_at' => 1]));
            } catch (Throwable $e) {
                unset($_SESSION['sso_user']);
                self::fail($e->getMessage());
            }
            // appka mohla pri prihlásení vymeniť session (session_regenerate_id) – údaje SSO zachovaj
            $_SESSION['sso_user'] = $ssoUser;
            if (is_string($r) && $r !== '') {
                $ret = self::safeReturn($r) ?: $ret;
            }
        }
        self::redirect($ret);
    }

    /** Bol používateľ prihlásený cez SSO a je jeho SSO prihlásenie stále platné? (lokálne prihlásenie = true) */
    public static function stillValid(): bool
    {
        if (!isset($_SESSION['sso_user'])) {
            return true;
        }
        return self::user() !== null;
    }

    /** Prihlásil sa používateľ v tejto session cez SSO? */
    public static function viaSso(): bool
    {
        return isset($_SESSION['sso_user']);
    }

    public static function config(string $key)
    {
        return self::$c[$key] ?? null;
    }

    private static function fail(string $msg): never
    {
        if (is_callable(self::$c['on_error'] ?? null)) {
            (self::$c['on_error'])($msg);
        }
        http_response_code(400);
        header('Content-Type: text/html; charset=utf-8');
        echo '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<div style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:1rem">'
            . '<h2>Prihlásenie sa nepodarilo</h2><p>' . htmlspecialchars($msg, ENT_QUOTES, 'UTF-8') . '</p>'
            . '<p><a href="' . htmlspecialchars(self::$c['auth_url'] . '/logout.php', ENT_QUOTES, 'UTF-8') . '">Prihlásiť sa iným účtom</a></p></div>';
        exit;
    }

    /** Odhlási z appky aj zo SSO (všetky appky). */
    public static function logout(?string $returnUrl = null): never
    {
        self::logoutLocal();
        $returnUrl ??= self::baseUrl();
        self::redirect(self::$c['auth_url'] . '/logout.php?' . http_build_query([
            'client_id' => self::$c['client_id'],
            'return'    => $returnUrl,
        ]));
    }

    /** Odhlási iba z tejto appky. */
    public static function logoutLocal(): void
    {
        unset($_SESSION['sso_user']);
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }

    // ------------------------------------------------------------------
    //  API pre mobilné appky (Bearer access token)
    // ------------------------------------------------------------------

    /** Overí "Authorization: Bearer ..." a vráti údaje, alebo null. */
    public static function verifyBearer(): ?array
    {
        $h = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if ($h === '' && function_exists('getallheaders')) {
            foreach (getallheaders() as $k => $v) {
                if (strcasecmp($k, 'Authorization') === 0) {
                    $h = $v;
                }
            }
        }
        if (!preg_match('/^Bearer\s+(\S+)$/i', (string) $h, $m)) {
            return null;
        }
        $c = self::decodeJwt($m[1]);
        if (!$c || ($c['typ'] ?? '') !== 'access') {
            return null;
        }
        return [
            'id' => (int) $c['sub'], 'username' => (string) $c['usr'], 'name' => (string) $c['name'],
            'email' => $c['email'] ?? null, 'role' => (string) $c['role'], 'sid' => (string) $c['sid'],
        ];
    }

    /** Ako verifyBearer, ale pri neplatnom tokene ukončí požiadavku s 401. */
    public static function requireBearer(?string $role = null): array
    {
        $u = self::verifyBearer();
        if (!$u) {
            header('WWW-Authenticate: Bearer');
            self::json(['error' => 'invalid_token'], 401);
        }
        if ($role !== null && $u['role'] !== $role && $u['role'] !== 'admin') {
            self::json(['error' => 'forbidden'], 403);
        }
        return $u;
    }

    /** Web session ALEBO Bearer token – pre API, ktoré volá web aj APK. */
    public static function currentUserAny(): ?array
    {
        return self::verifyBearer() ?? self::user();
    }

    // ------------------------------------------------------------------
    //  Interné
    // ------------------------------------------------------------------

    private static function recheck(array $u): ?array
    {
        $ts = time();
        $payload = [
            'client_id' => self::$c['client_id'],
            'sid'       => $u['sid'],
            'sub'       => (string) $u['id'],
            'ts'        => $ts,
        ];
        $payload['sig'] = hash_hmac('sha256', "{$payload['client_id']}|{$payload['sid']}|{$payload['sub']}|$ts", self::$c['client_secret']);
        $res = self::post(self::$c['auth_url'] . '/api/session.php', $payload);

        if ($res === null) {
            // SSO server nedostupný – nechaj používateľa prihláseného, skúsime neskôr.
            $_SESSION['sso_user']['checked_at'] = time() - 60 * max(0, (int) self::$c['recheck_minutes'] - 1);
            return $u;
        }
        if (empty($res['active'])) {
            self::logoutLocal();
            return null;
        }
        $_SESSION['sso_user']['role'] = (string) $res['role'];
        $_SESSION['sso_user']['name'] = (string) ($res['name'] ?? $u['name']);
        $_SESSION['sso_user']['email'] = $res['email'] ?? $u['email'];
        $_SESSION['sso_user']['checked_at'] = time();
        return $_SESSION['sso_user'];
    }

    private static function post(string $url, array $data): ?array
    {
        $body = http_build_query($data);
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 5,
            ]);
            $out = curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
        } else {
            $ctx = stream_context_create(['http' => [
                'method' => 'POST', 'header' => "Content-Type: application/x-www-form-urlencoded\r\n",
                'content' => $body, 'timeout' => 5, 'ignore_errors' => true,
            ]]);
            $out = @file_get_contents($url, false, $ctx);
            $code = 200;
            foreach ($http_response_header ?? [] as $hl) {
                if (preg_match('#^HTTP/\S+\s+(\d+)#', $hl, $m)) {
                    $code = (int) $m[1];
                }
            }
        }
        if ($out === false || $code >= 500 || $code === 0) {
            error_log('SsoClient: SSO server nedostupný (' . $url . ', HTTP ' . $code . ')');
            return null;
        }
        $j = json_decode((string) $out, true);
        if (!is_array($j)) {
            return null;
        }
        if ($code >= 400) {
            error_log('SsoClient: kontrola session zlyhala: ' . ($j['error'] ?? $code));
            return ['active' => false];
        }
        return $j;
    }

    private static function decodeJwt(string $jwt): ?array
    {
        $p = explode('.', $jwt);
        if (count($p) !== 3) {
            return null;
        }
        $b64 = function (string $s) {
            $s = strtr($s, '-_', '+/');
            return base64_decode($s . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        };
        $header = json_decode((string) $b64($p[0]), true);
        if (($header['alg'] ?? '') !== 'HS256') {
            return null;
        }
        $sig = rtrim(strtr(base64_encode(hash_hmac('sha256', "$p[0].$p[1]", self::$c['client_secret'], true)), '+/', '-_'), '=');
        if (!hash_equals($sig, $p[2])) {
            return null;
        }
        $c = json_decode((string) $b64($p[1]), true);
        if (!is_array($c)
            || ($c['aud'] ?? '') !== self::$c['client_id']
            || !str_starts_with((string) ($c['iss'] ?? ''), self::$c['auth_url'])
            || time() > (int) ($c['exp'] ?? 0) + 30) {
            return null;
        }
        return $c;
    }

    private static function safeReturn(string $r): string
    {
        // iba relatívna cesta na tomto serveri
        if ($r === '' || $r[0] !== '/' || str_starts_with($r, '//') || str_contains($r, '\\') || preg_match('/[\r\n]/', $r)) {
            return '';
        }
        return $r;
    }

    private static function baseUrl(): string
    {
        $u = parse_url(self::$c['callback_url']);
        return $u['scheme'] . '://' . $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '') . self::$c['cookie_path'];
    }

    private static function isAjax(): bool
    {
        return strtolower($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'xmlhttprequest'
            || str_contains((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json');
    }

    private static function redirect(string $url): never
    {
        header('Location: ' . $url, true, 302);
        exit;
    }

    private static function json(array $data, int $code): never
    {
        http_response_code($code);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($data, JSON_UNESCAPED_UNICODE);
        exit;
    }
}
