<?php
declare(strict_types=1);

final class Auth
{
    private static ?array $user = null;
    private static bool $loaded = false;

    // ---------- Aktuálny používateľ ----------

    public static function user(): ?array
    {
        if (self::$loaded) {
            return self::$user;
        }
        self::$loaded = true;

        $uid = $_SESSION['uid'] ?? null;
        $sid = $_SESSION['sid'] ?? null;
        if (!$uid || !$sid) {
            return null;
        }
        $row = Db::one(
            'SELECT u.*, s.id AS session_id, s.last_seen_at AS session_seen
               FROM sso_sessions s JOIN sso_users u ON u.id = s.user_id
              WHERE s.id = ? AND s.user_id = ? AND s.revoked = 0
                AND s.expires_at > UTC_TIMESTAMP() AND u.is_active = 1',
            [$sid, $uid]
        );
        if (!$row) {
            unset($_SESSION['uid'], $_SESSION['sid']);
            return null;
        }
        // Posuvná platnosť – stačí aktualizovať raz za 5 minút.
        if (strtotime($row['session_seen'] . ' UTC') < time() - 300) {
            Db::run(
                'UPDATE sso_sessions SET last_seen_at = UTC_TIMESTAMP(), expires_at = ? WHERE id = ?',
                [utc_now(86400 * (int) cfg('session_days', 30)), $sid]
            );
        }
        self::$user = $row;
        return $row;
    }

    public static function requireUser(): array
    {
        $u = self::user();
        if (!$u) {
            redirect(base_path('index.php') . '?continue=' . urlencode((string) $_SERVER['REQUEST_URI']));
        }
        return $u;
    }

    public static function requireAdmin(): array
    {
        $u = self::requireUser();
        if (!(int) $u['is_admin']) {
            http_response_code(403);
            exit('Prístup iba pre administrátora.');
        }
        return $u;
    }

    // ---------- Prihlásenie / odhlásenie ----------

    public static function tooManyAttempts(): bool
    {
        $n = (int) Db::value(
            'SELECT COUNT(*) FROM sso_login_attempts
              WHERE ip = ? AND success = 0 AND created_at > UTC_TIMESTAMP() - INTERVAL 15 MINUTE',
            [client_ip()]
        );
        return $n >= (int) cfg('max_failed_logins', 10);
    }

    private static function logAttempt(?string $username, bool $ok, string $method): void
    {
        Db::run(
            'INSERT INTO sso_login_attempts (ip, username, success, method, created_at) VALUES (?,?,?,?,UTC_TIMESTAMP())',
            [client_ip(), $username !== null ? substr($username, 0, 100) : null, $ok ? 1 : 0, $method]
        );
        if (random_int(1, 50) === 1) {
            Db::run('DELETE FROM sso_login_attempts WHERE created_at < UTC_TIMESTAMP() - INTERVAL 30 DAY');
            Db::run('DELETE FROM sso_codes WHERE expires_at < UTC_TIMESTAMP() - INTERVAL 1 DAY');
            Db::run('DELETE FROM sso_sessions WHERE expires_at < UTC_TIMESTAMP() - INTERVAL 30 DAY');
            Db::run('DELETE FROM sso_refresh_tokens WHERE expires_at < UTC_TIMESTAMP() - INTERVAL 30 DAY');
        }
    }

    public static function passwordLogin(string $username, string $password): ?array
    {
        if (self::tooManyAttempts()) {
            throw new RuntimeException('Príliš veľa neúspešných pokusov. Skús to o 15 minút.');
        }
        $u = Db::one('SELECT * FROM sso_users WHERE username = ? AND is_active = 1', [$username]);
        $ok = $u && $u['password_hash'] && password_verify($password, $u['password_hash']);
        self::logAttempt($username, (bool) $ok, 'password');
        if (!$ok) {
            return null;
        }
        if (password_needs_rehash($u['password_hash'], PASSWORD_DEFAULT)) {
            Db::run('UPDATE sso_users SET password_hash = ? WHERE id = ?', [password_hash($password, PASSWORD_DEFAULT), $u['id']]);
        }
        self::startSession((int) $u['id'], 'password');
        return $u;
    }

    public static function passkeyLoginFailed(): void
    {
        self::logAttempt(null, false, 'passkey');
    }

    public static function startSession(int $userId, string $method, string $kind = 'web', ?string $deviceName = null): string
    {
        $sid = bin2hex(random_bytes(24));
        Db::run(
            'INSERT INTO sso_sessions (id, user_id, kind, method, device_name, ip, user_agent, created_at, last_seen_at, expires_at)
             VALUES (?,?,?,?,?,?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP(),?)',
            [
                $sid, $userId, $kind, $method, $deviceName, client_ip(), user_agent(),
                utc_now(86400 * ($kind === 'app' ? (int) cfg('refresh_token_days', 180) : (int) cfg('session_days', 30))),
            ]
        );
        Db::run('UPDATE sso_users SET last_login_at = UTC_TIMESTAMP() WHERE id = ?', [$userId]);
        if ($kind === 'web') {
            session_regenerate_id(true);
            $_SESSION['uid'] = $userId;
            $_SESSION['sid'] = $sid;
            self::$loaded = false;
            if ($method !== 'password') {
                self::logAttempt(null, true, $method);
            }
        }
        return $sid;
    }

    public static function logout(): void
    {
        if (!empty($_SESSION['sid'])) {
            self::revokeSession($_SESSION['sid']);
        }
        $_SESSION = [];
        session_regenerate_id(true);
        self::$user = null;
    }

    public static function revokeSession(string $sid): void
    {
        Db::run('UPDATE sso_sessions SET revoked = 1 WHERE id = ?', [$sid]);
        Db::run('UPDATE sso_refresh_tokens SET revoked = 1 WHERE session_id = ?', [$sid]);
    }

    public static function sessionActive(string $sid, ?int $userId = null): bool
    {
        $sql = 'SELECT s.id FROM sso_sessions s JOIN sso_users u ON u.id = s.user_id
                 WHERE s.id = ? AND s.revoked = 0 AND s.expires_at > UTC_TIMESTAMP() AND u.is_active = 1';
        $p = [$sid];
        if ($userId !== null) {
            $sql .= ' AND s.user_id = ?';
            $p[] = $userId;
        }
        return (bool) Db::one($sql, $p);
    }

    // ---------- Appky ----------

    public static function app(string $clientId): ?array
    {
        return Db::one('SELECT * FROM sso_apps WHERE client_id = ? AND is_active = 1', [$clientId]);
    }

    public static function redirectAllowed(array $app, string $uri): bool
    {
        foreach (preg_split('/\R/', (string) $app['redirect_uris']) as $allowed) {
            $allowed = trim($allowed);
            if ($allowed !== '' && hash_equals($allowed, $uri)) {
                return true;
            }
        }
        return false;
    }

    /** Rola používateľa v appke, alebo null ak nemá prístup. Admin SSO má prístup všade. */
    public static function roleIn(array $user, array $app): ?string
    {
        $role = Db::value('SELECT role FROM sso_user_apps WHERE user_id = ? AND app_id = ?', [$user['id'], $app['id']]);
        if ($role !== null) {
            return (string) $role;
        }
        return (int) $user['is_admin'] ? 'admin' : null;
    }

    public static function userApps(array $user): array
    {
        if ((int) $user['is_admin']) {
            return Db::all(
                "SELECT a.*, COALESCE(ua.role, 'admin') AS role FROM sso_apps a
                   LEFT JOIN sso_user_apps ua ON ua.app_id = a.id AND ua.user_id = ?
                  WHERE a.is_active = 1 ORDER BY a.name",
                [$user['id']]
            );
        }
        return Db::all(
            'SELECT a.*, ua.role FROM sso_apps a JOIN sso_user_apps ua ON ua.app_id = a.id
              WHERE ua.user_id = ? AND a.is_active = 1 ORDER BY a.name',
            [$user['id']]
        );
    }

    public static function claims(array $user, array $app, string $sid, string $role): array
    {
        return [
            'iss'  => base_url(),
            'aud'  => $app['client_id'],
            'sub'  => (string) $user['id'],
            'usr'  => $user['username'],
            'name' => $user['display_name'] ?: $user['username'],
            'email' => $user['email'],
            'role' => $role,
            'sid'  => $sid,
            'iat'  => time(),
        ];
    }

    // ---------- Mobilné appky (authorization code + PKCE) ----------

    public static function createCode(array $user, array $app, string $sid, string $redirectUri, string $challenge, string $deviceName): string
    {
        $code = random_token(32);
        Db::run(
            'INSERT INTO sso_codes (code_hash, app_id, user_id, web_session_id, redirect_uri, code_challenge, device_name, expires_at)
             VALUES (?,?,?,?,?,?,?,?)',
            [hash('sha256', $code), $app['id'], $user['id'], $sid, $redirectUri, $challenge, $deviceName, utc_now(120)]
        );
        return $code;
    }

    public static function issueAppTokens(array $user, array $app, string $sid, string $role, ?string $deviceName): array
    {
        $refresh = random_token(48);
        Db::run(
            'INSERT INTO sso_refresh_tokens (token_hash, app_id, user_id, session_id, device_name, created_at, last_used_at, expires_at)
             VALUES (?,?,?,?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP(),?)',
            [hash('sha256', $refresh), $app['id'], $user['id'], $sid, $deviceName, utc_now(86400 * (int) cfg('refresh_token_days', 180))]
        );
        $ttl = 60 * (int) cfg('access_token_minutes', 15);
        $claims = self::claims($user, $app, $sid, $role) + ['typ' => 'access', 'exp' => time() + $ttl];
        return [
            'access_token'  => Jwt::encode($claims, $app['secret']),
            'token_type'    => 'Bearer',
            'expires_in'    => $ttl,
            'refresh_token' => $refresh,
            'user'          => [
                'id' => (int) $user['id'], 'username' => $user['username'],
                'name' => $claims['name'], 'email' => $user['email'], 'role' => $role,
            ],
        ];
    }
}
