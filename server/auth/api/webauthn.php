<?php
declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    json_out(['error' => 'Iba POST.'], 405);
}
csrf_check($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');

$in = json_in();
$action = $_GET['action'] ?? '';

try {
    switch ($action) {
        case 'login_options':
            if (Auth::tooManyAttempts()) {
                json_out(['error' => 'Príliš veľa neúspešných pokusov. Skús to o 15 minút.'], 429);
            }
            // Bez allowCredentials – prehliadač ponúkne uložené passkeys pre túto doménu.
            json_out(WebAuthn::loginOptions());

        case 'login_verify':
            try {
                $res = WebAuthn::verifyLogin($in, function (string $credId) {
                    return Db::one(
                        'SELECT p.* FROM sso_passkeys p JOIN sso_users u ON u.id = p.user_id
                          WHERE p.credential_id = ? AND u.is_active = 1',
                        [$credId]
                    );
                });
            } catch (RuntimeException $e) {
                Auth::passkeyLoginFailed();
                throw $e;
            }
            Db::run(
                'UPDATE sso_passkeys SET sign_count = ?, last_used_at = UTC_TIMESTAMP() WHERE id = ?',
                [$res['sign_count'], $res['passkey']['id']]
            );
            Auth::startSession((int) $res['passkey']['user_id'], 'passkey');
            $continue = safe_local_path($in['continue'] ?? null) ?? base_path('index.php');
            json_out(['ok' => true, 'redirect' => $continue]);

        case 'register_options':
            $u = Auth::user();
            if (!$u) {
                json_out(['error' => 'Najprv sa prihlás.'], 401);
            }
            $ids = array_column(Db::all('SELECT credential_id FROM sso_passkeys WHERE user_id = ?', [$u['id']]), 'credential_id');
            json_out(WebAuthn::registrationOptions($u, $ids));

        case 'register_verify':
            $u = Auth::user();
            if (!$u) {
                json_out(['error' => 'Najprv sa prihlás.'], 401);
            }
            $r = WebAuthn::verifyRegistration($in);
            $name = trim((string) ($in['name'] ?? ''));
            if ($name === '') {
                $name = guess_device_name();
            }
            Db::run(
                'INSERT INTO sso_passkeys (user_id, credential_id, public_key_pem, sign_count, name, created_at)
                 VALUES (?,?,?,?,?,UTC_TIMESTAMP())',
                [$u['id'], $r['credential_id'], $r['public_key_pem'], $r['sign_count'], mb_substr($name, 0, 100)]
            );
            flash('Odtlačok/zariadenie „' . $name . '“ je pridané.');
            json_out(['ok' => true]);
    }
    json_out(['error' => 'Neznáma akcia.'], 400);
} catch (PDOException $e) {
    if ((string) $e->getCode() === '23000') {
        json_out(['error' => 'Toto zariadenie už je zaregistrované.'], 409);
    }
    error_log('SSO webauthn: ' . $e->getMessage());
    json_out(['error' => 'Chyba databázy.'], 500);
} catch (Throwable $e) {
    json_out(['error' => $e->getMessage()], 400);
}

function guess_device_name(): string
{
    $ua = user_agent();
    return match (true) {
        str_contains($ua, 'Android')   => 'Android',
        str_contains($ua, 'iPhone')    => 'iPhone',
        str_contains($ua, 'iPad')      => 'iPad',
        str_contains($ua, 'Windows')   => 'Windows',
        str_contains($ua, 'Macintosh') => 'Mac',
        str_contains($ua, 'Linux')     => 'Linux',
        default                        => 'Zariadenie',
    };
}
