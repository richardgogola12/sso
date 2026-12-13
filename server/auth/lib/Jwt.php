<?php
declare(strict_types=1);

/** Minimálny JWT (HS256) – rovnaký formát overuje aj sso_client.php v appkách. */
final class Jwt
{
    public static function encode(array $payload, string $secret): string
    {
        $h = b64u_enc(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
        $p = b64u_enc(json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        $s = b64u_enc(hash_hmac('sha256', "$h.$p", $secret, true));
        return "$h.$p.$s";
    }

    /** Vráti payload alebo null, ak podpis/čas nesedí. */
    public static function decode(string $jwt, string $secret, int $leeway = 30): ?array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }
        [$h, $p, $s] = $parts;
        try {
            $header = json_decode(b64u_dec($h), true);
            if (($header['alg'] ?? '') !== 'HS256') {
                return null;
            }
            $expected = b64u_enc(hash_hmac('sha256', "$h.$p", $secret, true));
            if (!hash_equals($expected, $s)) {
                return null;
            }
            $payload = json_decode(b64u_dec($p), true);
        } catch (Throwable) {
            return null;
        }
        if (!is_array($payload)) {
            return null;
        }
        if (isset($payload['exp']) && time() > (int) $payload['exp'] + $leeway) {
            return null;
        }
        return $payload;
    }
}
