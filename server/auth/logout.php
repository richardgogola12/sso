<?php
declare(strict_types=1);

/**
 * Odhlásenie zo všetkých appiek (zruší SSO session).
 * Z appky: logout.php?client_id=cloud&return=https://.../cloud/
 * (return musí začínať adresou appky alebo jednou z jej redirect_uri)
 */
require __DIR__ . '/bootstrap.php';

$return = null;
$clientId = (string) ($_GET['client_id'] ?? '');
$ret = (string) ($_GET['return'] ?? '');
if ($clientId !== '' && $ret !== '' && ($app = Auth::app($clientId))) {
    $prefixes = array_filter(array_merge([(string) $app['url']], preg_split('/\R/', (string) $app['redirect_uris'])));
    foreach ($prefixes as $p) {
        $p = trim($p);
        // povolíme návrat na adresu appky alebo čokoľvek pod ňou
        $root = preg_replace('#[^/]*$#', '', $p);
        if ($root !== '' && preg_match('#^https?://[^/]+/#', $root) && str_starts_with($ret, $root)) {
            $return = $ret;
            break;
        }
    }
}

Auth::logout();
flash('Bol si odhlásený zo všetkých aplikácií.', 'info');
redirect($return ?? base_path('index.php'));
