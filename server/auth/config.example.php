<?php
// Skopíruj ako config.php a doplň údaje. config.php NIKDY nedávaj na GitHub.
return [
    'db' => [
        'host'    => 'localhost',
        'port'    => 3306,
        'name'    => 'databaza',
        'user'    => 'pouzivatel',
        'pass'    => 'heslo',
        'charset' => 'utf8mb4',
    ],

    // Verejná adresa servera (bez lomky na konci) a cesta, kde beží auth.
    'public_origin' => 'https://example.sk',
    'base_path'     => '/auth',

    // WebAuthn (odtlačok): doména, pre ktorú platia passkeys.
    // Musí sedieť s doménou v public_origin (alebo byť jej nadradenou doménou).
    'rp_id'   => 'example.sk',
    'rp_name' => 'Moje appky',

    // Ako dlho vydrží prihlásenie bez aktivity (dni).
    'session_days' => 30,

    // Mobilné appky: platnosť access tokenu (min.) a refresh tokenu (dni).
    'access_token_minutes' => 15,
    'refresh_token_days'   => 180,

    // Ochrana proti hádaniu hesla: max. neúspešných pokusov z jednej IP za 15 min.
    'max_failed_logins' => 10,

    // Updater pre samotný auth (GitHub repo vo formáte vlastnik/repo, token iba pre súkromné repo).
    'update' => [
        'repo'         => '',
        'github_token' => '',
    ],
];
