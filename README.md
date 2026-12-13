# SSO – spoločné prihlásenie a updater

- `server/auth/` – prihlasovacia služba (PHP 8.1+, MySQL/MariaDB, bez Composera): heslo + odtlačok (passkey), používatelia, prístupy do appiek, tokeny pre mobilné appky
- `client/sso_client.php` – napojenie PHP appky na SSO (1 súbor)
- `client/updater.php` – aktualizácie PHP appky z GitHub Releases so zálohou, migráciami a vrátením (1 súbor)
- `android/ssokit/` – Android knižnica: prihlásenie, odomknutie odtlačkom, aktualizácie APK
- `templates/` – GitHub Actions šablóny pre PHP a Android appky

Návod: [docs/NAVOD.md](docs/NAVOD.md)

Vydanie verzie: `git tag v1.0.1 && git push origin v1.0.1`
