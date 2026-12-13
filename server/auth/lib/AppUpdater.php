<?php
declare(strict_types=1);

/**
 * AppUpdater – spoločný updater pre PHP appky z GitHub Releases.
 *
 * Postup aktualizácie:
 *   1. stiahne ZIP z posledného GitHub Release
 *   2. zálohuje súbory appky a jej tabuľky v databáze (do backups/)
 *   3. prepíše súbory – config a priečinky s dátami nechá bez zmeny
 *   4. spustí nové databázové migrácie (migrations/NNN_nazov.sql alebo .php)
 *   5. ak čokoľvek zlyhá, vráti zálohu súborov aj databázy
 *
 * Funguje bez exec() a bez Composera (stačí rozšírenie zip a curl).
 */
final class AppUpdater
{
    public const LIB_VERSION = '1.0.0';

    private array $c;
    private array $log = [];

    /**
     * @param array $config [
     *   'repo'          => 'vlastnik/repo',              // povinné
     *   'app_dir'       => __DIR__,                      // koreň appky (kde je version.json)
     *   'github_token'  => '',                           // iba pre súkromné repo
     *   'pdo'           => $pdo,                         // PDO pripojenie (pre migrácie a zálohu DB)
     *   'table_prefix'  => 'cloud_',                     // tabuľky appky – tie sa zálohujú
     *   'preserve'      => ['config.php', 'uploads/'],   // čo sa pri update NIKDY neprepíše
     *   'backup_dir'    => __DIR__ . '/backups',
     *   'migrations_dir'=> 'migrations',                 // relatívne k app_dir
     *   'asset_pattern' => '/\.zip$/i',
     *   'keep_backups'  => 5,
     *   'cache_minutes' => 60,
     * ]
     */
    public function __construct(array $config)
    {
        $appDir = rtrim($config['app_dir'] ?? '', '/\\');
        if ($appDir === '' || !is_dir($appDir)) {
            throw new InvalidArgumentException('AppUpdater: neplatný app_dir.');
        }
        $this->c = $config + [
            'github_token'   => '',
            'pdo'            => null,
            'table_prefix'   => '',
            'preserve'       => ['config.php'],
            'backup_dir'     => $appDir . '/backups',
            'migrations_dir' => 'migrations',
            'asset_pattern'  => '/\.zip$/i',
            'keep_backups'   => 5,
            'cache_minutes'  => 60,
            'api_base'       => 'https://api.github.com',
        ];
        $this->c['app_dir'] = $appDir;
        $this->c['backup_dir'] = rtrim($this->c['backup_dir'], '/\\');
        // Zálohy, priečinok .git a version cache sa nikdy neprepisujú.
        $this->c['preserve'][] = $this->relative($this->c['backup_dir']) . '/';
        $this->c['preserve'][] = '.git/';
    }

    // =====================================================================
    //  Verzia a kontrola
    // =====================================================================

    public function currentVersion(): string
    {
        $f = $this->c['app_dir'] . '/version.json';
        if (!is_file($f)) {
            return '0.0.0';
        }
        $j = json_decode((string) file_get_contents($f), true);
        return (string) ($j['version'] ?? '0.0.0');
    }

    /** @return array{current:string, latest:?string, has_update:bool, notes:string, published_at:?string, asset:?array, error:?string} */
    public function check(bool $force = false): array
    {
        $cacheFile = $this->c['backup_dir'] . '/.update_check.json';
        $current = $this->currentVersion();
        if (!$force && is_file($cacheFile) && filemtime($cacheFile) > time() - 60 * (int) $this->c['cache_minutes']) {
            $cached = json_decode((string) file_get_contents($cacheFile), true);
            if (is_array($cached)) {
                $cached['current'] = $current;
                $cached['has_update'] = $cached['latest'] !== null && self::compare($cached['latest'], $current) > 0;
                return $cached;
            }
        }

        $result = ['current' => $current, 'latest' => null, 'has_update' => false, 'notes' => '',
                   'published_at' => null, 'asset' => null, 'error' => null];
        try {
            $rel = $this->api(rtrim($this->c['api_base'], '/') . '/repos/' . $this->c['repo'] . '/releases/latest');
            $latest = ltrim((string) ($rel['tag_name'] ?? ''), 'vV');
            $asset = null;
            foreach ($rel['assets'] ?? [] as $a) {
                if (preg_match($this->c['asset_pattern'], (string) $a['name'])) {
                    $asset = ['name' => $a['name'], 'api_url' => $a['url'],
                              'download_url' => $a['browser_download_url'], 'size' => (int) $a['size']];
                    break;
                }
            }
            $result['latest'] = $latest !== '' ? $latest : null;
            $result['notes'] = (string) ($rel['body'] ?? '');
            $result['published_at'] = $rel['published_at'] ?? null;
            $result['asset'] = $asset;
            $result['has_update'] = $result['latest'] !== null && $asset !== null && self::compare($latest, $current) > 0;
        } catch (Throwable $e) {
            $result['error'] = $e->getMessage();
            return $result; // chybu necachujeme
        }
        $this->ensureBackupDir();
        @file_put_contents($cacheFile, json_encode($result));
        return $result;
    }

    /** Porovná verzie typu 1.2.10 (vráti -1/0/1). */
    public static function compare(string $a, string $b): int
    {
        $norm = fn ($v) => preg_replace('/[^0-9.].*$/', '', ltrim($v, 'vV'));
        return version_compare($norm($a) ?: '0', $norm($b) ?: '0');
    }

    // =====================================================================
    //  Aktualizácia
    // =====================================================================

    /** @return string[] log krokov; pri chybe vyhodí výnimku (po vrátení zálohy). */
    public function update(): array
    {
        $this->log = [];
        $info = $this->check(true);
        if ($info['error']) {
            throw new RuntimeException('Kontrola verzie zlyhala: ' . $info['error']);
        }
        if (!$info['has_update']) {
            $this->say('Appka je aktuálna (' . $info['current'] . ').');
            return $this->log;
        }
        if (!class_exists(ZipArchive::class)) {
            throw new RuntimeException('Na serveri chýba PHP rozšírenie zip.');
        }

        $this->ensureBackupDir();
        $lock = fopen($this->c['backup_dir'] . '/.update.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            throw new RuntimeException('Aktualizácia už prebieha.');
        }

        @set_time_limit(600);
        $from = $info['current'];
        $to = $info['latest'];
        $stamp = gmdate('Ymd_His');
        $tmpZip = $this->c['backup_dir'] . "/download_{$to}.zip";
        $filesBackup = null;
        $dbBackup = null;

        try {
            $this->say("Aktualizujem $from → $to");

            $this->download($info['asset'], $tmpZip);
            $this->say('Stiahnuté: ' . $info['asset']['name'] . ' (' . round(filesize($tmpZip) / 1024) . ' kB)');

            $zip = new ZipArchive();
            if ($zip->open($tmpZip) !== true) {
                throw new RuntimeException('Stiahnutý ZIP sa nedá otvoriť.');
            }
            $root = $this->zipRoot($zip);
            $verJson = $zip->getFromName($root . 'version.json');
            $zipVer = $verJson ? (string) (json_decode($verJson, true)['version'] ?? '') : '';
            if ($zipVer === '' || self::compare($zipVer, $to) !== 0) {
                throw new RuntimeException("Verzia v ZIP ($zipVer) nesedí s releasom ($to).");
            }

            $filesBackup = $this->c['backup_dir'] . "/files_{$from}_{$stamp}.zip";
            $n = $this->backupFiles($filesBackup);
            $this->say("Záloha súborov: $n súborov");

            if ($this->c['pdo'] instanceof PDO && $this->c['table_prefix'] !== '') {
                $dbBackup = $this->c['backup_dir'] . "/db_{$from}_{$stamp}.sql";
                $t = $this->backupDb($dbBackup);
                $this->say("Záloha databázy: $t tabuliek");
            }

            $written = $this->extract($zip, $root);
            $zip->close();
            $this->say("Prepísané súbory: $written");

            if ($this->c['pdo'] instanceof PDO) {
                foreach ($this->migrate() as $m) {
                    $this->say("Migrácia: $m");
                }
            }

            if (function_exists('opcache_reset')) {
                @opcache_reset();
            }
            $this->pruneBackups();
            @unlink($this->c['backup_dir'] . '/.update_check.json');
            $this->say("Hotovo – verzia $to.");
        } catch (Throwable $e) {
            $this->say('CHYBA: ' . $e->getMessage());
            if ($filesBackup && is_file($filesBackup)) {
                try {
                    $this->restoreFiles($filesBackup);
                    $this->say('Súbory vrátené zo zálohy.');
                } catch (Throwable $e2) {
                    $this->say('Vrátenie súborov zlyhalo: ' . $e2->getMessage());
                }
            }
            if ($dbBackup && is_file($dbBackup)) {
                try {
                    $this->restoreDb($dbBackup);
                    $this->say('Databáza vrátená zo zálohy.');
                } catch (Throwable $e2) {
                    $this->say('Vrátenie databázy zlyhalo: ' . $e2->getMessage());
                }
            }
            throw new RuntimeException(implode("\n", $this->log), 0, $e);
        } finally {
            @unlink($tmpZip);
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return $this->log;
    }

    /** Zoznam záloh (od najnovšej) – pre ručné vrátenie. */
    public function backups(): array
    {
        $out = [];
        foreach (glob($this->c['backup_dir'] . '/files_*.zip') ?: [] as $f) {
            if (!preg_match('/files_(.+)_(\d{8}_\d{6})\.zip$/', basename($f), $m)) {
                continue;
            }
            $db = $this->c['backup_dir'] . "/db_{$m[1]}_{$m[2]}.sql";
            $out[] = ['id' => "{$m[1]}_{$m[2]}", 'version' => $m[1], 'created' => $m[2],
                      'size' => filesize($f) + (is_file($db) ? filesize($db) : 0), 'has_db' => is_file($db)];
        }
        usort($out, fn ($a, $b) => strcmp($b['created'], $a['created']));
        return $out;
    }

    /** Vráti appku na zálohu (súbory + DB). */
    public function rollback(string $id): array
    {
        $this->log = [];
        if (!preg_match('/^[0-9A-Za-z.\-]+_\d{8}_\d{6}$/', $id)) {
            throw new InvalidArgumentException('Neplatná záloha.');
        }
        $files = $this->c['backup_dir'] . "/files_$id.zip";
        $db = $this->c['backup_dir'] . "/db_$id.sql";
        if (!is_file($files)) {
            throw new RuntimeException('Záloha neexistuje.');
        }
        $this->restoreFiles($files);
        $this->say('Súbory vrátené.');
        if (is_file($db) && $this->c['pdo'] instanceof PDO) {
            $this->restoreDb($db);
            $this->say('Databáza vrátená.');
        }
        if (function_exists('opcache_reset')) {
            @opcache_reset();
        }
        @unlink($this->c['backup_dir'] . '/.update_check.json');
        return $this->log;
    }

    // =====================================================================
    //  Migrácie
    // =====================================================================

    /**
     * Spustí migrácie, ktoré ešte neprebehli. Súbory migrations/NNN_nazov.sql
     * (príkazy oddelené ;) alebo .php (vráti function(PDO $pdo): void).
     * @return string[] názvy spustených migrácií
     */
    public function migrate(): array
    {
        $pdo = $this->c['pdo'];
        if (!$pdo instanceof PDO) {
            return [];
        }
        $dir = $this->c['app_dir'] . '/' . trim($this->c['migrations_dir'], '/');
        if (!is_dir($dir)) {
            return [];
        }
        $table = $this->schemaTable();
        $pdo->exec("CREATE TABLE IF NOT EXISTS `$table` (
            migration VARCHAR(190) NOT NULL PRIMARY KEY,
            applied_at DATETIME NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $done = array_flip($pdo->query("SELECT migration FROM `$table`")->fetchAll(PDO::FETCH_COLUMN));

        $files = array_merge(glob($dir . '/*.sql') ?: [], glob($dir . '/*.php') ?: []);
        usort($files, fn ($a, $b) => strnatcmp(basename($a), basename($b)));

        $ran = [];
        foreach ($files as $f) {
            $name = basename($f);
            if (isset($done[$name])) {
                continue;
            }
            if (str_ends_with($name, '.php')) {
                $fn = require $f;
                if (!is_callable($fn)) {
                    throw new RuntimeException("Migrácia $name nevracia funkciu.");
                }
                $fn($pdo);
            } else {
                foreach (self::splitSql((string) file_get_contents($f)) as $stmt) {
                    $pdo->exec($stmt);
                }
            }
            $st = $pdo->prepare("INSERT INTO `$table` (migration, applied_at) VALUES (?, UTC_TIMESTAMP())");
            $st->execute([$name]);
            $ran[] = $name;
        }
        return $ran;
    }

    public function pendingMigrations(): array
    {
        $pdo = $this->c['pdo'];
        $dir = $this->c['app_dir'] . '/' . trim($this->c['migrations_dir'], '/');
        if (!$pdo instanceof PDO || !is_dir($dir)) {
            return [];
        }
        $table = $this->schemaTable();
        try {
            $done = array_flip($pdo->query("SELECT migration FROM `$table`")->fetchAll(PDO::FETCH_COLUMN));
        } catch (Throwable) {
            $done = [];
        }
        $all = array_map('basename', array_merge(glob($dir . '/*.sql') ?: [], glob($dir . '/*.php') ?: []));
        sort($all, SORT_NATURAL);
        return array_values(array_filter($all, fn ($n) => !isset($done[$n])));
    }

    private function schemaTable(): string
    {
        return preg_replace('/[^A-Za-z0-9_]/', '', $this->c['table_prefix']) . 'schema_version';
    }

    /** Rozdelí SQL na príkazy podľa ; (rešpektuje úvodzovky a komentáre). */
    public static function splitSql(string $sql): array
    {
        $out = [];
        $buf = '';
        $len = strlen($sql);
        $q = null;
        for ($i = 0; $i < $len; $i++) {
            $ch = $sql[$i];
            if ($q === null) {
                if ($ch === '-' && ($sql[$i + 1] ?? '') === '-') {
                    $nl = strpos($sql, "\n", $i);
                    $i = $nl === false ? $len : $nl;
                    $buf .= "\n";
                    continue;
                }
                if ($ch === '/' && ($sql[$i + 1] ?? '') === '*') {
                    $end = strpos($sql, '*/', $i + 2);
                    $i = $end === false ? $len : $end + 1;
                    continue;
                }
                if ($ch === "'" || $ch === '"' || $ch === '`') {
                    $q = $ch;
                } elseif ($ch === ';') {
                    if (trim($buf) !== '') {
                        $out[] = trim($buf);
                    }
                    $buf = '';
                    continue;
                }
            } elseif ($ch === '\\' && $q !== '`') {
                $buf .= $ch . ($sql[$i + 1] ?? '');
                $i++;
                continue;
            } elseif ($ch === $q) {
                $q = null;
            }
            $buf .= $ch;
        }
        if (trim($buf) !== '') {
            $out[] = trim($buf);
        }
        return $out;
    }

    // =====================================================================
    //  Admin panel (Bootstrap 5) – volaj v admine appky
    // =====================================================================

    /**
     * Spracuje POST akcie a vráti HTML panel. $csrf = token z appky (overí ho volajúci aj panel).
     * Použitie: echo $updater->adminPanel($_SESSION['csrf']);
     */
    public function adminPanel(string $csrf): string
    {
        $msg = '';
        $act = $_POST['updater_action'] ?? null;
        if ($act !== null) {
            if (!hash_equals($csrf, (string) ($_POST['updater_csrf'] ?? ''))) {
                $msg = $this->alert('danger', 'Neplatný bezpečnostný token.');
            } else {
                try {
                    if ($act === 'check') {
                        $this->check(true);
                        $msg = $this->alert('info', 'Skontrolované.');
                    } elseif ($act === 'update') {
                        $msg = $this->alert('success', nl2br(self::e(implode("\n", $this->update()))));
                    } elseif ($act === 'rollback') {
                        $msg = $this->alert('warning', nl2br(self::e(implode("\n", $this->rollback((string) ($_POST['backup'] ?? ''))))));
                    } elseif ($act === 'migrate') {
                        $ran = $this->migrate();
                        $msg = $this->alert('success', $ran ? 'Spustené: ' . self::e(implode(', ', $ran)) : 'Žiadne nové migrácie.');
                    }
                } catch (Throwable $e) {
                    $msg = $this->alert('danger', nl2br(self::e($e->getMessage())));
                }
            }
        }

        $i = $this->check();
        $form = fn (string $action, string $label, string $cls, string $extra = '') =>
            '<form method="post" class="d-inline" onsubmit="this.querySelector(\'button\').disabled=true">'
            . '<input type="hidden" name="updater_csrf" value="' . self::e($csrf) . '">'
            . '<input type="hidden" name="updater_action" value="' . $action . '">' . $extra
            . '<button class="btn btn-sm ' . $cls . '">' . $label . '</button></form> ';

        $h = $msg . '<div class="card mb-3"><div class="card-body">';
        $h .= '<h5 class="card-title">Aktualizácie</h5>';
        $h .= '<p class="mb-1">Nainštalovaná verzia: <strong>' . self::e($i['current']) . '</strong></p>';
        if ($i['error']) {
            $h .= '<p class="text-danger small mb-2">Nepodarilo sa skontrolovať GitHub: ' . self::e($i['error']) . '</p>';
        } elseif ($i['latest']) {
            $h .= '<p class="mb-2">Najnovšia na GitHube: <strong>' . self::e($i['latest']) . '</strong>'
                . ($i['has_update'] ? ' <span class="badge bg-success">nová verzia</span>' : ' <span class="badge bg-secondary">aktuálne</span>')
                . '</p>';
            if ($i['has_update'] && $i['notes'] !== '') {
                $h .= '<details class="mb-2"><summary>Čo je nové</summary><pre class="small bg-light p-2 mt-1" style="white-space:pre-wrap">'
                    . self::e($i['notes']) . '</pre></details>';
            }
        }
        $h .= $form('check', 'Skontrolovať teraz', 'btn-outline-secondary');
        if ($i['has_update']) {
            $h .= $form('update', 'Aktualizovať na ' . self::e((string) $i['latest']), 'btn-primary');
        }
        $pending = $this->pendingMigrations();
        if ($pending) {
            $h .= $form('migrate', 'Spustiť migrácie (' . count($pending) . ')', 'btn-warning');
        }

        $b = $this->backups();
        if ($b) {
            $h .= '<hr><h6>Zálohy</h6><table class="table table-sm align-middle mb-0"><tbody>';
            foreach ($b as $x) {
                $d = DateTime::createFromFormat('Ymd_His', $x['created'], new DateTimeZone('UTC'));
                $d?->setTimezone(new DateTimeZone(date_default_timezone_get()));
                $h .= '<tr><td>v' . self::e($x['version']) . '</td><td>' . ($d ? $d->format('d.m.Y H:i') : '') . '</td>'
                    . '<td>' . round($x['size'] / 1048576, 1) . ' MB' . ($x['has_db'] ? ' + DB' : '') . '</td><td class="text-end">'
                    . $form('rollback', 'Vrátiť', 'btn-outline-danger', '<input type="hidden" name="backup" value="' . self::e($x['id']) . '">')
                    . '</td></tr>';
            }
            $h .= '</tbody></table>';
        }
        return $h . '</div></div>';
    }

    // =====================================================================
    //  Interné
    // =====================================================================

    private function say(string $m): void
    {
        $this->log[] = $m;
    }

    private static function e(string $s): string
    {
        return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
    }

    private function alert(string $type, string $html): string
    {
        return '<div class="alert alert-' . $type . '">' . $html . '</div>';
    }

    private function ensureBackupDir(): void
    {
        $d = $this->c['backup_dir'];
        if (!is_dir($d) && !@mkdir($d, 0750, true)) {
            throw new RuntimeException("Nedá sa vytvoriť priečinok záloh: $d");
        }
        if (!is_file("$d/.htaccess")) {
            @file_put_contents("$d/.htaccess", "<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Deny from all\n</IfModule>\n");
        }
        if (!is_file("$d/index.html")) {
            @file_put_contents("$d/index.html", '');
        }
    }

    private function relative(string $abs): string
    {
        $base = $this->c['app_dir'] . '/';
        $abs = str_replace('\\', '/', $abs);
        return str_starts_with($abs, str_replace('\\', '/', $base)) ? substr($abs, strlen($base)) : basename($abs);
    }

    private function isPreserved(string $rel): bool
    {
        $rel = ltrim(str_replace('\\', '/', $rel), '/');
        foreach ($this->c['preserve'] as $p) {
            $p = ltrim(str_replace('\\', '/', (string) $p), '/');
            if ($p === '') {
                continue;
            }
            if (str_ends_with($p, '/') ? str_starts_with($rel . '/', $p) || str_starts_with($rel, $p) : $rel === $p) {
                return true;
            }
        }
        return false;
    }

    private function http(string $url, array $headers, ?string $saveTo = null): string
    {
        if (!function_exists('curl_init')) {
            throw new RuntimeException('Na serveri chýba PHP rozšírenie curl.');
        }
        $ch = curl_init($url);
        $fh = null;
        $opts = [
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 5,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT        => $saveTo ? 300 : 30,
            CURLOPT_HTTPHEADER     => array_merge(['User-Agent: AppUpdater/' . self::LIB_VERSION], $headers),
            CURLOPT_FAILONERROR    => false,
        ];
        if ($saveTo) {
            $fh = fopen($saveTo, 'wb');
            $opts[CURLOPT_FILE] = $fh;
        } else {
            $opts[CURLOPT_RETURNTRANSFER] = true;
        }
        curl_setopt_array($ch, $opts);
        $body = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($fh) {
            fclose($fh);
        }
        if ($body === false) {
            throw new RuntimeException("Sieťová chyba: $err");
        }
        if ($code >= 400) {
            if ($saveTo) {
                $body = (string) @file_get_contents($saveTo);
                @unlink($saveTo);
            }
            $msg = json_decode((string) $body, true)['message'] ?? ('HTTP ' . $code);
            if ($code === 404) {
                $msg = 'Release alebo repo sa nenašlo (pri súkromnom repe treba github_token).';
            }
            throw new RuntimeException($msg);
        }
        return $saveTo ? '' : (string) $body;
    }

    private function api(string $url): array
    {
        $h = ['Accept: application/vnd.github+json', 'X-GitHub-Api-Version: 2022-11-28'];
        if ($this->c['github_token'] !== '') {
            $h[] = 'Authorization: Bearer ' . $this->c['github_token'];
        }
        $j = json_decode($this->http($url, $h), true);
        if (!is_array($j)) {
            throw new RuntimeException('Neplatná odpoveď z GitHubu.');
        }
        return $j;
    }

    private function download(array $asset, string $to): void
    {
        if ($this->c['github_token'] !== '') {
            // Súkromné repo: cez API s tokenom (GitHub presmeruje na podpísanú adresu).
            $this->http($asset['api_url'], ['Accept: application/octet-stream', 'Authorization: Bearer ' . $this->c['github_token']], $to);
        } else {
            $this->http($asset['download_url'], [], $to);
        }
        if (!is_file($to) || filesize($to) < 100) {
            throw new RuntimeException('Sťahovanie zlyhalo.');
        }
    }

    /** Ak je všetko v ZIP v jednom priečinku, vráti jeho názov s lomkou. */
    private function zipRoot(ZipArchive $zip): string
    {
        if ($zip->locateName('version.json') !== false) {
            return '';
        }
        $first = null;
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $n = $zip->getNameIndex($i);
            $top = explode('/', $n)[0] . '/';
            if ($first === null) {
                $first = $top;
            } elseif ($top !== $first) {
                return '';
            }
        }
        return (string) $first;
    }

    private function extract(ZipArchive $zip, string $root): int
    {
        $count = 0;
        $base = $this->c['app_dir'];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $name = $zip->getNameIndex($i);
            if ($root !== '' && !str_starts_with($name, $root)) {
                continue;
            }
            $rel = substr($name, strlen($root));
            if ($rel === '' || str_ends_with($rel, '/')) {
                continue;
            }
            if (str_contains($rel, '..') || str_starts_with($rel, '/') || str_contains($rel, ':')) {
                throw new RuntimeException("Podozrivá cesta v ZIP: $rel");
            }
            if ($this->isPreserved($rel)) {
                continue;
            }
            $target = $base . '/' . $rel;
            $dir = dirname($target);
            if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
                throw new RuntimeException("Nedá sa vytvoriť priečinok $dir");
            }
            $data = $zip->getFromIndex($i);
            if ($data === false) {
                throw new RuntimeException("Nedá sa prečítať $rel zo ZIP");
            }
            $tmp = $target . '.upd_tmp';
            if (file_put_contents($tmp, $data) === false || !@rename($tmp, $target)) {
                @unlink($tmp);
                throw new RuntimeException("Nedá sa zapísať $rel (práva k súborom?)");
            }
            $count++;
        }
        return $count;
    }

    private function backupFiles(string $to): int
    {
        $zip = new ZipArchive();
        if ($zip->open($to, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            throw new RuntimeException('Nedá sa vytvoriť záloha súborov.');
        }
        $base = $this->c['app_dir'];
        $n = 0;
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::SELF_FIRST
        );
        foreach ($it as $f) {
            if (!$f->isFile()) {
                continue;
            }
            $rel = ltrim(str_replace('\\', '/', substr($f->getPathname(), strlen($base))), '/');
            if ($this->isPreserved($rel) || str_ends_with($rel, '.upd_tmp')) {
                continue;
            }
            $zip->addFile($f->getPathname(), $rel);
            $n++;
        }
        $zip->close();
        return $n;
    }

    private function restoreFiles(string $backupZip): void
    {
        $zip = new ZipArchive();
        if ($zip->open($backupZip) !== true) {
            throw new RuntimeException('Záloha súborov sa nedá otvoriť.');
        }
        $this->extract($zip, '');
        $inBackup = [];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $inBackup[$zip->getNameIndex($i)] = true;
        }
        $zip->close();

        // Zmaž súbory, ktoré pribudli až po zálohe (napr. nové migrácie), okrem chránených.
        $base = $this->c['app_dir'];
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $f) {
            $rel = ltrim(str_replace('\\', '/', substr($f->getPathname(), strlen($base))), '/');
            if ($this->isPreserved($rel)) {
                continue;
            }
            if ($f->isFile() && !isset($inBackup[$rel]) && !str_ends_with($rel, '.upd_tmp')) {
                @unlink($f->getPathname());
            }
        }
    }

    private const SEP = "\n-- @@STATEMENT@@\n";

    private function appTables(): array
    {
        $pdo = $this->c['pdo'];
        $like = str_replace(['\\', '_', '%'], ['\\\\', '\\_', '\\%'], $this->c['table_prefix']) . '%';
        $st = $pdo->prepare('SHOW FULL TABLES WHERE Table_type = \'BASE TABLE\'');
        $st->execute();
        $tables = [];
        foreach ($st->fetchAll(PDO::FETCH_NUM) as $r) {
            if (str_starts_with($r[0], $this->c['table_prefix'])) {
                $tables[] = $r[0];
            }
        }
        unset($like);
        return $tables;
    }

    private function backupDb(string $to): int
    {
        $pdo = $this->c['pdo'];
        $fh = fopen($to, 'wb');
        if (!$fh) {
            throw new RuntimeException('Nedá sa vytvoriť záloha databázy.');
        }
        fwrite($fh, '-- AppUpdater DB backup ' . gmdate('c') . self::SEP);
        fwrite($fh, 'SET FOREIGN_KEY_CHECKS=0' . self::SEP);
        $tables = $this->appTables();
        foreach ($tables as $t) {
            $create = $pdo->query("SHOW CREATE TABLE `$t`")->fetch(PDO::FETCH_NUM)[1];
            fwrite($fh, "DROP TABLE IF EXISTS `$t`" . self::SEP . $create . self::SEP);
            $rows = $pdo->query("SELECT * FROM `$t`", PDO::FETCH_ASSOC);
            $batch = [];
            $cols = null;
            foreach ($rows as $row) {
                $cols ??= '(`' . implode('`,`', array_keys($row)) . '`)';
                $batch[] = '(' . implode(',', array_map(
                    fn ($v) => $v === null ? 'NULL' : $pdo->quote((string) $v),
                    array_values($row)
                )) . ')';
                if (count($batch) >= 200) {
                    fwrite($fh, "INSERT INTO `$t` $cols VALUES " . implode(',', $batch) . self::SEP);
                    $batch = [];
                }
            }
            if ($batch) {
                fwrite($fh, "INSERT INTO `$t` $cols VALUES " . implode(',', $batch) . self::SEP);
            }
        }
        fwrite($fh, 'SET FOREIGN_KEY_CHECKS=1' . self::SEP);
        fclose($fh);
        return count($tables);
    }

    private function restoreDb(string $file): void
    {
        $pdo = $this->c['pdo'];
        $pdo->exec('SET FOREIGN_KEY_CHECKS=0');
        // Zmaž aj tabuľky, ktoré pridala neúspešná migrácia.
        foreach ($this->appTables() as $t) {
            $pdo->exec("DROP TABLE IF EXISTS `$t`");
        }
        foreach (explode(self::SEP, (string) file_get_contents($file)) as $stmt) {
            $stmt = trim($stmt);
            if ($stmt === '' || str_starts_with($stmt, '-- AppUpdater')) {
                continue;
            }
            $pdo->exec($stmt);
        }
        $pdo->exec('SET FOREIGN_KEY_CHECKS=1');
    }

    private function pruneBackups(): void
    {
        $keep = max(1, (int) $this->c['keep_backups']);
        foreach (array_slice($this->backups(), $keep) as $b) {
            @unlink($this->c['backup_dir'] . "/files_{$b['id']}.zip");
            @unlink($this->c['backup_dir'] . "/db_{$b['id']}.sql");
        }
    }
}
