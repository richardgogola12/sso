# Spoločné prihlásenie (SSO) a updater – návod

Systém má tri časti:

| Časť | Kde beží | Na čo slúži |
|---|---|---|
| `server/auth/` | na hostingu, napr. `https://example.sk/auth/` | prihlásenie heslom a odtlačkom, používatelia, prístupy do appiek |
| `client/sso_client.php` + `client/updater.php` | skopírované v každej PHP appke | napojenie appky na SSO + aktualizácie z GitHubu |
| `android/ssokit/` | skopírované v každej Android appke | prihlásenie v APK, odomknutie odtlačkom, aktualizácie APK |

---

## 1. Nasadenie auth servera

1. Nahraj obsah priečinka `server/auth/` na hosting do priečinka `auth` (vedľa ostatných appiek).
2. Vedľa súborov daj `config.php` (vzor je `config.example.php`). Dôležité nastavenia:
   - `public_origin`: adresa webu bez lomky na konci, napr. `https://example.sk`
   - `base_path`: `/auth`
   - `rp_id`: doména pre odtlačky, napr. `example.sk`. **Neskôr ju už nemeň**, inak prestanú fungovať všetky uložené odtlačky.
3. Otvor `https://example.sk/auth/install.php`. Vytvoria sa tabuľky (všetky majú prefix `sso_`) a založíš prvého administrátora.
4. Po prihlásení v **Profile** klikni na **Pridať toto zariadenie**. Urob to na mobile aj na počítači.
5. Zmaž `install.php` (aj tak sa sám zamkne, keď už existuje používateľ).

> Odtlačok (WebAuthn) funguje iba cez **HTTPS** (alebo na `localhost` pri testovaní).

### Aktualizácia auth servera
V `config.php` nastav `'update' => ['repo' => 'vlastnik/sso']`. Potom v **Administrácia → Aktualizácie** uvidíš novú verziu a aktualizuješ ju jedným klikom. Pred aktualizáciou sa automaticky zálohujú súbory aj tabuľky `sso_*`.

---

## 2. Pridanie appky do SSO

V **Administrácia → Aplikácie → Nová aplikácia** vyplň:

- **client_id**: krátky identifikátor, napr. `cloud`
- **Adresa appky**: napr. `https://example.sk/cloud/` (zobrazí sa ako odkaz v prehľade „Moje aplikácie“)
- **Redirect URI**, každú na nový riadok:
  - web: `https://example.sk/cloud/sso_callback.php`
  - Android: `cloudapp://sso` (vlastná schéma appky)

Potom v záložke **Používatelia** nastav, kto má do appky prístup a s akou rolou (`používateľ` / `admin appky`).
Administrátor SSO má prístup do všetkých appiek automaticky.

---

## 3. Napojenie PHP appky

### 3.1 Súbory
Skopíruj do appky:
```
lib/sso_client.php
lib/updater.php        (ak chceš aj aktualizácie)
sso_callback.php       (nový, 2 riadky – nižšie)
```

### 3.2 Config appky
```php
'sso' => [
    'auth_url'      => 'https://example.sk/auth',
    'client_id'     => 'cloud',
    'client_secret' => '…',          // Administrácia → Aplikácie → Zobraziť secret
],
```

### 3.3 Inicializácia (napr. v `bootstrap.php` appky)
```php
require __DIR__ . '/lib/sso_client.php';

SsoClient::init([
    'auth_url'      => $config['sso']['auth_url'],
    'client_id'     => $config['sso']['client_id'],
    'client_secret' => $config['sso']['client_secret'],
    'callback_url'  => 'https://example.sk/cloud/sso_callback.php',
    'session_name'  => 'CLOUD_SID',     // vlastný názov → žiadne kolízie s inými appkami
]);
```
`SsoClient::init` spustí session so správnym názvom aj cestou cookie, takže vlastné `session_start()` v appke treba **odstrániť**.

### 3.4 `sso_callback.php`
```php
<?php
require __DIR__ . '/bootstrap.php';
SsoClient::handleCallback();
```

### 3.5 Použitie
```php
$user = SsoClient::requireLogin();          // neprihláseného presmeruje na SSO
// $user = ['id' => 1, 'username' => 'jano', 'name' => 'Jano', 'email' => …, 'role' => 'admin']

SsoClient::requireLogin('admin');           // stránka iba pre admina appky
if (SsoClient::hasRole('admin')) { … }

SsoClient::logout();                         // odhlási zo všetkých appiek
```

- **ID používateľa** (`$user['id']`) je rovnaké vo všetkých appkách. Ak má appka vlastnú tabuľku používateľov, pridaj do nej stĺpec `sso_user_id` a pri prvom prihlásení si záznam priraď alebo vytvor.
- AJAX volania (hlavička `Accept: application/json`) dostanú namiesto presmerovania odpoveď `401 {"error":"unauthenticated"}`.
- Každých 5 minút si appka overí na SSO, či ťa medzitým niekto neodhlásil alebo ti nezmenil rolu (`recheck_minutes`).

### 3.6 API pre mobilnú appku
```php
$user = SsoClient::requireBearer();         // overí "Authorization: Bearer …" z APK
$user = SsoClient::currentUserAny();        // web session ALEBO token z APK
```
Ak Apache neodovzdáva hlavičku Authorization do PHP, pridaj do `.htaccess` appky:
```
SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1
```

---

## 4. Updater v PHP appke

### 4.1 V admine appky
```php
require __DIR__ . '/lib/updater.php';

$updater = new AppUpdater([
    'repo'         => 'vlastnik/cloud',
    'github_token' => '',                          // iba pre súkromné repo
    'app_dir'      => __DIR__,
    'pdo'          => $pdo,
    'table_prefix' => 'cloud_',                    // tabuľky appky → zálohujú sa pred updatom
    'preserve'     => ['config.php', 'uploads/', 'data/'],   // NIKDY sa neprepíšu
]);

echo $updater->adminPanel($_SESSION['csrf']);     // tlačidlá Skontrolovať / Aktualizovať / Vrátiť
```

### 4.2 Čo musí appka mať
- `version.json` v koreni (vytvorí ho GitHub Actions z tagu)
- priečinok `migrations/` s číslovanými súbormi:
  - `001_init.sql`, `002_pridaj_stlpec.sql` … (príkazy oddelené `;`)
  - alebo `003_prevod_dat.php`, ktorý vracia `function (PDO $pdo): void { … }`
- Raz spustená migrácia sa už nespustí znova. Evidencia je v tabuľke `<prefix>schema_version`.

### 4.3 Vydanie verzie
1. Do repa appky skopíruj `templates/php-app-release.yml` ako `.github/workflows/release.yml`.
2. Vydanie: `git tag v1.4.0 && git push origin v1.4.0`.
3. GitHub Actions skontroluje syntax PHP, zabalí ZIP (bez `config.php`, `uploads/`, `backups/`) a vytvorí Release.
4. V admine appky klikni **Aktualizovať**.

**Čo urobí aktualizácia:** stiahne ZIP, zálohuje súbory aj tabuľky s prefixom, prepíše súbory (okrem `preserve`) a spustí nové migrácie. Ak niečo zlyhá, **automaticky vráti** súbory aj databázu. Posledných 5 záloh sa dá vrátiť ručne tlačidlom **Vrátiť**.
Nepotrebuje `exec()` ani Composer, stačia rozšírenia `zip` a `curl`.

---

## 5. Android appka (ssokit)

### 5.1 Pridanie knižnice
1. Skopíruj priečinok `android/ssokit` do Android projektu vedľa `app/`.
2. `settings.gradle.kts`: `include(":ssokit")`
3. `app/build.gradle.kts`: `implementation(project(":ssokit"))`, minSdk aspoň 26.

### 5.2 Manifest appky
```xml
<activity
    android:name="sk.rgogola.ssokit.SsoRedirectActivity"
    android:exported="true"
    android:launchMode="singleTask"
    android:theme="@android:style/Theme.Translucent.NoTitleBar">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="cloudapp" android:host="sso" />
    </intent-filter>
</activity>
```
Schéma (`cloudapp`) musí byť pre každú appku iná a `cloudapp://sso` musí byť medzi redirect URI v SSO admine.

### 5.3 Kód
```kotlin
// Application.onCreate()
Sso.init(this, Sso.Config(
    authUrl = "https://example.sk/auth",
    clientId = "cloud",
    redirectUri = "cloudapp://sso",
))

// Hlavná aktivita (FragmentActivity / AppCompatActivity)
lifecycleScope.launch {
    if (!Sso.isLoggedIn) { Sso.login(this@MainActivity); return@launch }
    if (!BiometricGate.unlock(this@MainActivity)) { finish(); return@launch }
    showContent(Sso.user.value!!)
}
ApkUpdater(this, "vlastnik/cloud").checkOnStart(this)

// Volanie API appky
val header = Sso.authorizationHeader()   // "Bearer …" (token sa sám obnovuje)
connection.setRequestProperty("Authorization", header)

// Odhlásenie
lifecycleScope.launch { Sso.logout() }
```

**Ako to funguje pre používateľa:** Pri prvom spustení sa otvorí prihlasovacia stránka SSO v Chrome. Ak je tam už prihlásený, stačí odtlačok a prihlásenie sa hneď vráti do appky. Potom si appka drží šifrovaný refresh token (platí 180 dní a pri každom použití sa vymení za nový). Pri ďalších spusteniach sa appka iba odomkne odtlačkom.

Zariadenie sa dá odhlásiť na diaľku v **Profile → Prihlásené zariadenia**.

### 5.4 Vydanie APK
1. Vytvor si **jeden** keystore pre všetky budúce verzie appky:
   `keytool -genkeypair -v -keystore release.jks -keyalg RSA -keysize 2048 -validity 10000 -alias app`
2. V GitHub repe nastav Secrets: `KEYSTORE_BASE64` (výstup `base64 -w0 release.jks`), `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`.
3. Skopíruj `templates/android-app-release.yml` do `.github/workflows/` a podľa `templates/android-build.gradle.kts.snippet` uprav `app/build.gradle.kts`.
4. `git tag v1.4.0 && git push origin v1.4.0` → Release s APK. Appka ho pri spustení nájde a ponúkne aktualizáciu.

> Keystore si odlož na bezpečné miesto. Ak ho stratíš, nové verzie sa cez starú appku už nenainštalujú.

---

## 6. Bezpečnosť – stručne

- `config.php` a `client_secret` nikdy nedávaj na GitHub (`.gitignore` je pripravený).
- Prihlásenie heslom má ochranu proti hádaniu: 10 chýb z jednej IP znamená 15 minút blokovania.
- Odtlačok je štandard WebAuthn/passkey. Na server sa ukladá iba verejný kľúč, odtlačok nikdy neopustí zariadenie.
- Tokeny pre web platia 2 minúty a dajú sa použiť iba raz (viazané na `state`). Access tokeny pre APK platia 15 minút.
- Ak niekto použije starý (už vymenený) refresh token, celé zariadenie sa odhlási, lebo môže ísť o ukradnutý token.
