<?php
declare(strict_types=1);

/**
 * WebAuthn (passkey / odtlačok) bez externých knižníc.
 * Podporované algoritmy: ES256 (-7, Android, iPhone, väčšina kľúčov) a RS256 (-257, Windows Hello).
 */
final class WebAuthn
{
    private const FLAG_UP = 0x01;
    private const FLAG_UV = 0x04;
    private const FLAG_AT = 0x40;

    public static function rpId(): string
    {
        return (string) cfg('rp_id');
    }

    public static function origin(): string
    {
        return rtrim((string) cfg('public_origin'), '/');
    }

    // ---------- Registrácia ----------

    public static function registrationOptions(array $user, array $existingCredIds): array
    {
        $challenge = random_bytes(32);
        $_SESSION['wa_reg_challenge'] = b64u_enc($challenge);
        $_SESSION['wa_reg_time'] = time();

        return [
            'challenge' => b64u_enc($challenge),
            'rp'        => ['id' => self::rpId(), 'name' => (string) cfg('rp_name', 'SSO')],
            'user'      => [
                'id'          => b64u_enc(self::userHandle((int) $user['id'])),
                'name'        => $user['username'],
                'displayName' => $user['display_name'] ?: $user['username'],
            ],
            'pubKeyCredParams' => [
                ['type' => 'public-key', 'alg' => -7],
                ['type' => 'public-key', 'alg' => -257],
            ],
            'timeout'                => 60000,
            'attestation'            => 'none',
            'authenticatorSelection' => [
                'residentKey'      => 'preferred',
                'requireResidentKey' => false,
                'userVerification' => 'required',
            ],
            'excludeCredentials' => array_map(
                fn ($id) => ['type' => 'public-key', 'id' => $id],
                $existingCredIds
            ),
        ];
    }

    /** @return array{credential_id:string, public_key_pem:string, sign_count:int} */
    public static function verifyRegistration(array $resp): array
    {
        $challenge = $_SESSION['wa_reg_challenge'] ?? null;
        unset($_SESSION['wa_reg_challenge']);
        if (!$challenge || time() - (int) ($_SESSION['wa_reg_time'] ?? 0) > 300) {
            throw new RuntimeException('Výzva vypršala, skús to znova.');
        }

        $clientDataJSON = b64u_dec((string) ($resp['clientDataJSON'] ?? ''));
        self::checkClientData($clientDataJSON, 'webauthn.create', $challenge);

        $att = Cbor::decode(b64u_dec((string) ($resp['attestationObject'] ?? '')));
        if (!is_array($att) || !isset($att['authData'])) {
            throw new RuntimeException('Neplatný attestationObject.');
        }
        $auth = self::parseAuthData($att['authData']);
        if (!($auth['flags'] & self::FLAG_AT) || $auth['credentialId'] === null) {
            throw new RuntimeException('Chýbajú údaje o kľúči.');
        }
        $pem = self::coseToPem($auth['coseKey']);

        return [
            'credential_id'  => b64u_enc($auth['credentialId']),
            'public_key_pem' => $pem,
            'sign_count'     => $auth['signCount'],
        ];
    }

    // ---------- Prihlásenie ----------

    public static function loginOptions(array $allowCredIds = []): array
    {
        $challenge = random_bytes(32);
        $_SESSION['wa_login_challenge'] = b64u_enc($challenge);
        $_SESSION['wa_login_time'] = time();

        $o = [
            'challenge'        => b64u_enc($challenge),
            'rpId'             => self::rpId(),
            'timeout'          => 60000,
            'userVerification' => 'required',
        ];
        if ($allowCredIds) {
            $o['allowCredentials'] = array_map(
                fn ($id) => ['type' => 'public-key', 'id' => $id],
                $allowCredIds
            );
        }
        return $o;
    }

    /**
     * Overí podpis. $findCredential(string $credIdB64u): ?array vráti riadok z sso_passkeys.
     * @return array{passkey:array, sign_count:int}
     */
    public static function verifyLogin(array $resp, callable $findCredential): array
    {
        $challenge = $_SESSION['wa_login_challenge'] ?? null;
        unset($_SESSION['wa_login_challenge']);
        if (!$challenge || time() - (int) ($_SESSION['wa_login_time'] ?? 0) > 300) {
            throw new RuntimeException('Výzva vypršala, skús to znova.');
        }

        $credId = (string) ($resp['id'] ?? '');
        $passkey = $findCredential($credId);
        if (!$passkey) {
            throw new RuntimeException('Tento odtlačok/kľúč nie je zaregistrovaný.');
        }

        $clientDataJSON = b64u_dec((string) ($resp['clientDataJSON'] ?? ''));
        self::checkClientData($clientDataJSON, 'webauthn.get', $challenge);

        $authDataRaw = b64u_dec((string) ($resp['authenticatorData'] ?? ''));
        $auth = self::parseAuthData($authDataRaw);

        if (!empty($resp['userHandle'])) {
            $uh = b64u_dec((string) $resp['userHandle']);
            if (!hash_equals(self::userHandle((int) $passkey['user_id']), $uh)) {
                throw new RuntimeException('Kľúč nepatrí tomuto používateľovi.');
            }
        }

        $signature = b64u_dec((string) ($resp['signature'] ?? ''));
        $signed = $authDataRaw . hash('sha256', $clientDataJSON, true);
        $ok = openssl_verify($signed, $signature, $passkey['public_key_pem'], OPENSSL_ALGO_SHA256);
        if ($ok !== 1) {
            throw new RuntimeException('Overenie podpisu zlyhalo.');
        }

        $stored = (int) $passkey['sign_count'];
        if ($stored > 0 && $auth['signCount'] > 0 && $auth['signCount'] <= $stored) {
            throw new RuntimeException('Počítadlo kľúča nesedí – kľúč mohol byť skopírovaný.');
        }

        return ['passkey' => $passkey, 'sign_count' => $auth['signCount']];
    }

    // ---------- Pomocné ----------

    /** Stabilný, nič neprezrádzajúci identifikátor používateľa pre autentifikátor. */
    public static function userHandle(int $userId): string
    {
        return substr(hash_hmac('sha256', 'uid:' . $userId, self::rpId() . '|sso-user-handle', true), 0, 16)
            . pack('N', $userId);
    }

    private static function checkClientData(string $json, string $type, string $challengeB64u): void
    {
        $cd = json_decode($json, true);
        if (!is_array($cd)) {
            throw new RuntimeException('Neplatné clientDataJSON.');
        }
        if (($cd['type'] ?? '') !== $type) {
            throw new RuntimeException('Nesprávny typ operácie.');
        }
        if (!hash_equals($challengeB64u, rtrim((string) ($cd['challenge'] ?? ''), '='))) {
            throw new RuntimeException('Výzva nesedí.');
        }
        if (($cd['origin'] ?? '') !== self::origin()) {
            throw new RuntimeException('Nesprávny pôvod (origin): ' . ($cd['origin'] ?? '?'));
        }
    }

    private static function parseAuthData(string $ad): array
    {
        if (strlen($ad) < 37) {
            throw new RuntimeException('authenticatorData je príliš krátke.');
        }
        $rpIdHash = substr($ad, 0, 32);
        if (!hash_equals(hash('sha256', self::rpId(), true), $rpIdHash)) {
            throw new RuntimeException('rpId nesedí.');
        }
        $flags = ord($ad[32]);
        if (!($flags & self::FLAG_UP)) {
            throw new RuntimeException('Chýba potvrdenie používateľa.');
        }
        if (!($flags & self::FLAG_UV)) {
            throw new RuntimeException('Chýba overenie odtlačkom/PIN.');
        }
        $signCount = unpack('N', substr($ad, 33, 4))[1];

        $credId = null;
        $cose = null;
        if ($flags & self::FLAG_AT) {
            $off = 37 + 16; // aaguid
            $len = unpack('n', substr($ad, $off, 2))[1];
            $off += 2;
            $credId = substr($ad, $off, $len);
            $off += $len;
            $cose = Cbor::decode($ad, $off);
        }
        return ['flags' => $flags, 'signCount' => $signCount, 'credentialId' => $credId, 'coseKey' => $cose];
    }

    private static function coseToPem(array $k): string
    {
        $kty = $k[1] ?? null;
        $alg = $k[3] ?? null;
        if ($kty === 2 && $alg === -7) {
            if (($k[-1] ?? null) !== 1 || strlen($k[-2] ?? '') !== 32 || strlen($k[-3] ?? '') !== 32) {
                throw new RuntimeException('Nepodporovaný EC kľúč.');
            }
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $k[-2] . $k[-3];
        } elseif ($kty === 3 && $alg === -257) {
            $n = self::derInt($k[-1]);
            $e = self::derInt($k[-2]);
            $rsaKey = self::derSeq($n . $e);
            $algId = hex2bin('300d06092a864886f70d0101010500');
            $der = self::derSeq($algId . "\x03" . self::derLen(strlen($rsaKey) + 1) . "\x00" . $rsaKey);
        } else {
            throw new RuntimeException('Nepodporovaný typ kľúča (alg ' . var_export($alg, true) . ').');
        }
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function derLen(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $b = ltrim(pack('N', $len), "\x00");
        return chr(0x80 | strlen($b)) . $b;
    }

    private static function derInt(string $bin): string
    {
        $bin = ltrim($bin, "\x00");
        if ($bin === '' || (ord($bin[0]) & 0x80)) {
            $bin = "\x00" . $bin;
        }
        return "\x02" . self::derLen(strlen($bin)) . $bin;
    }

    private static function derSeq(string $content): string
    {
        return "\x30" . self::derLen(strlen($content)) . $content;
    }
}
