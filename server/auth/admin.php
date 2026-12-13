<?php
declare(strict_types=1);

require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/lib/AppUpdater.php';

$me = Auth::requireAdmin();
$tab = $_GET['tab'] ?? 'users';
$self = fn (array $q = []) => base_path('admin.php') . '?' . http_build_query(['tab' => $tab] + $q);

function clean_client_id(string $s): string
{
    return strtolower(preg_replace('/[^A-Za-z0-9_-]/', '', $s));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    csrf_check();
    $a = $_POST['action'];
    try {
        switch ($a) {
            // ----- používatelia -----
            case 'user_add':
                $un = trim(post('username'));
                if (!preg_match('/^[A-Za-z0-9._@-]{3,64}$/', $un)) {
                    throw new RuntimeException('Meno: 3–64 znakov, písmená, čísla, . _ - @');
                }
                if (mb_strlen(post('password')) < 8) {
                    throw new RuntimeException('Heslo musí mať aspoň 8 znakov.');
                }
                Db::run(
                    'INSERT INTO sso_users (username, display_name, email, password_hash, is_admin) VALUES (?,?,?,?,?)',
                    [$un, trim(post('display_name')) ?: null, trim(post('email')) ?: null,
                     password_hash(post('password'), PASSWORD_DEFAULT), !empty($_POST['is_admin']) ? 1 : 0]
                );
                flash("Používateľ $un pridaný.");
                redirect($self(['user' => Db::pdo()->lastInsertId()]));

            case 'user_save':
                $id = (int) post('id');
                $isMe = $id === (int) $me['id'];
                Db::run(
                    'UPDATE sso_users SET display_name = ?, email = ?, is_admin = ?, is_active = ? WHERE id = ?',
                    [trim(post('display_name')) ?: null, trim(post('email')) ?: null,
                     $isMe ? 1 : (!empty($_POST['is_admin']) ? 1 : 0), $isMe ? 1 : (!empty($_POST['is_active']) ? 1 : 0), $id]
                );
                if (($pw = (string) ($_POST['password'] ?? '')) !== '') {
                    if (mb_strlen($pw) < 8) {
                        throw new RuntimeException('Heslo musí mať aspoň 8 znakov.');
                    }
                    Db::run('UPDATE sso_users SET password_hash = ? WHERE id = ?', [password_hash($pw, PASSWORD_DEFAULT), $id]);
                }
                // prístupy do appiek
                Db::run('DELETE FROM sso_user_apps WHERE user_id = ?', [$id]);
                foreach ((array) ($_POST['access'] ?? []) as $appId => $role) {
                    $role = preg_replace('/[^a-z0-9_-]/', '', strtolower((string) $role));
                    if ($role !== '' && $role !== 'none') {
                        Db::run('INSERT INTO sso_user_apps (user_id, app_id, role) VALUES (?,?,?)', [$id, (int) $appId, $role]);
                    }
                }
                if (empty($_POST['is_active']) && !$isMe) {
                    foreach (Db::all('SELECT id FROM sso_sessions WHERE user_id = ? AND revoked = 0', [$id]) as $s) {
                        Auth::revokeSession($s['id']);
                    }
                }
                flash('Uložené.');
                redirect($self(['user' => $id]));

            case 'user_delete':
                $id = (int) post('id');
                if ($id === (int) $me['id']) {
                    throw new RuntimeException('Seba nemôžeš zmazať.');
                }
                Db::run('DELETE FROM sso_users WHERE id = ?', [$id]);
                flash('Používateľ zmazaný.');
                redirect($self());

            case 'user_logout_all':
                foreach (Db::all('SELECT id FROM sso_sessions WHERE user_id = ? AND revoked = 0', [(int) post('id')]) as $s) {
                    Auth::revokeSession($s['id']);
                }
                flash('Používateľ odhlásený zo všetkých zariadení.');
                redirect($self(['user' => (int) post('id')]));

            // ----- aplikácie -----
            case 'app_add':
            case 'app_save':
                $cid = clean_client_id(post('client_id'));
                if ($cid === '') {
                    throw new RuntimeException('Zadaj client_id (napr. cloud).');
                }
                $uris = implode("\n", array_filter(array_map('trim', preg_split('/\R/', post('redirect_uris')))));
                foreach (preg_split('/\R/', $uris) as $u) {
                    if ($u !== '' && !preg_match('#^(https?://[^\s]+|[a-z][a-z0-9+.-]*://[^\s]*)$#i', $u)) {
                        throw new RuntimeException("Neplatná redirect URI: $u");
                    }
                }
                $data = [$cid, trim(post('name')) ?: $cid, trim(post('url')) ?: null, $uris,
                         trim(post('github_repo')) ?: null, !empty($_POST['is_active']) ? 1 : 0];
                if ($a === 'app_add') {
                    Db::run(
                        'INSERT INTO sso_apps (client_id, name, url, redirect_uris, github_repo, is_active, secret) VALUES (?,?,?,?,?,?,?)',
                        array_merge($data, [bin2hex(random_bytes(32))])
                    );
                    $id = (int) Db::pdo()->lastInsertId();
                    flash('Aplikácia pridaná. Skopíruj si client_secret do configu appky.');
                } else {
                    $id = (int) post('id');
                    Db::run(
                        'UPDATE sso_apps SET client_id = ?, name = ?, url = ?, redirect_uris = ?, github_repo = ?, is_active = ? WHERE id = ?',
                        array_merge($data, [$id])
                    );
                    flash('Uložené.');
                }
                redirect($self(['app' => $id]));

            case 'app_secret':
                Db::run('UPDATE sso_apps SET secret = ? WHERE id = ?', [bin2hex(random_bytes(32)), (int) post('id')]);
                flash('Nový client_secret vygenerovaný – zmeň ho aj v configu appky, inak prihlásenie prestane fungovať.', 'warning');
                redirect($self(['app' => (int) post('id')]));

            case 'app_delete':
                Db::run('DELETE FROM sso_apps WHERE id = ?', [(int) post('id')]);
                flash('Aplikácia zmazaná.');
                redirect($self());

            // ----- relácie -----
            case 'session_revoke':
                Auth::revokeSession(post('sid'));
                flash('Relácia zrušená.');
                redirect($self());
        }
    } catch (PDOException $e) {
        flash((string) $e->getCode() === '23000' ? 'Taký záznam už existuje (meno/client_id).' : 'Chyba databázy: ' . $e->getMessage(), 'danger');
        redirect($self($_GET));
    } catch (RuntimeException $e) {
        flash($e->getMessage(), 'danger');
        redirect($self(array_diff_key($_GET, ['tab' => 1])));
    }
}

View::head('Administrácia', $me);
$tabs = ['users' => 'Používatelia', 'apps' => 'Aplikácie', 'sessions' => 'Prihlásenia', 'update' => 'Aktualizácie'];
echo '<ul class="nav nav-tabs mb-4">';
foreach ($tabs as $k => $label) {
    echo '<li class="nav-item"><a class="nav-link' . ($tab === $k ? ' active' : '') . '" href="'
        . h(base_path('admin.php') . '?tab=' . $k) . '">' . $label . '</a></li>';
}
echo '</ul>';

// =====================================================================
if ($tab === 'users') {
    $users = Db::all(
        'SELECT u.*, (SELECT COUNT(*) FROM sso_passkeys p WHERE p.user_id = u.id) AS passkeys
           FROM sso_users u ORDER BY u.username'
    );
    $editId = (int) ($_GET['user'] ?? 0);
    $edit = $editId ? Db::one('SELECT * FROM sso_users WHERE id = ?', [$editId]) : null;
    ?>
    <div class="row g-4">
      <div class="col-lg-6">
        <table class="table table-hover align-middle">
          <thead><tr><th>Meno</th><th>Odtlačky</th><th>Posledné prihlásenie</th></tr></thead>
          <tbody>
          <?php foreach ($users as $u): ?>
            <tr class="<?= $u['id'] == $editId ? 'table-active' : '' ?>" style="cursor:pointer"
                onclick="location.href='<?= h($self(['user' => $u['id']])) ?>'">
              <td><strong><?= h($u['username']) ?></strong>
                <?= (int) $u['is_admin'] ? '<span class="badge text-bg-primary">admin</span>' : '' ?>
                <?= (int) $u['is_active'] ? '' : '<span class="badge text-bg-secondary">vypnutý</span>' ?>
                <div class="small text-body-secondary"><?= h($u['display_name']) ?></div></td>
              <td><?= (int) $u['passkeys'] ?></td>
              <td class="small"><?= h(local_time($u['last_login_at'])) ?></td>
            </tr>
          <?php endforeach ?>
          </tbody>
        </table>
        <div class="card"><div class="card-body">
          <h2 class="h6">Nový používateľ</h2>
          <form method="post" class="row g-2"><?= csrf_field() ?><input type="hidden" name="action" value="user_add">
            <div class="col-6"><input class="form-control" name="username" placeholder="Prihlasovacie meno" required></div>
            <div class="col-6"><input class="form-control" name="display_name" placeholder="Zobrazované meno"></div>
            <div class="col-6"><input class="form-control" name="email" type="email" placeholder="E-mail"></div>
            <div class="col-6"><input class="form-control" name="password" type="text" placeholder="Heslo (min. 8)" required autocomplete="new-password"></div>
            <div class="col-6 form-check ms-2"><input class="form-check-input" type="checkbox" name="is_admin" id="na"><label class="form-check-label" for="na">Administrátor</label></div>
            <div class="col-12"><button class="btn btn-primary">Pridať</button></div>
          </form>
        </div></div>
      </div>
      <div class="col-lg-6">
      <?php if ($edit):
          $apps = Db::all('SELECT a.*, ua.role FROM sso_apps a LEFT JOIN sso_user_apps ua ON ua.app_id = a.id AND ua.user_id = ? ORDER BY a.name', [$edit['id']]);
          $isMe = (int) $edit['id'] === (int) $me['id']; ?>
        <div class="card shadow-sm"><div class="card-body">
          <h2 class="h5"><?= h($edit['username']) ?></h2>
          <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="user_save"><input type="hidden" name="id" value="<?= (int) $edit['id'] ?>">
            <div class="row g-2 mb-2">
              <div class="col-6"><label class="form-label small mb-0">Zobrazované meno</label><input class="form-control" name="display_name" value="<?= h($edit['display_name']) ?>"></div>
              <div class="col-6"><label class="form-label small mb-0">E-mail</label><input class="form-control" name="email" value="<?= h($edit['email']) ?>"></div>
              <div class="col-12"><label class="form-label small mb-0">Nové heslo (nechaj prázdne = bez zmeny)</label><input class="form-control" name="password" autocomplete="new-password"></div>
            </div>
            <div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="is_admin" id="ia" <?= (int) $edit['is_admin'] ? 'checked' : '' ?> <?= $isMe ? 'disabled' : '' ?>><label class="form-check-label" for="ia">Administrátor SSO</label></div>
            <div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="is_active" id="iac" <?= (int) $edit['is_active'] ? 'checked' : '' ?> <?= $isMe ? 'disabled' : '' ?>><label class="form-check-label" for="iac">Aktívny</label></div>
            <h3 class="h6 mt-3">Prístup do aplikácií</h3>
            <?php if ((int) $edit['is_admin']): ?><p class="small text-body-secondary">Admin SSO má prístup všade s rolou „admin“, ak nižšie nenastavíš inú.</p><?php endif ?>
            <table class="table table-sm align-middle">
              <?php foreach ($apps as $ap): ?>
                <tr><td><?= h($ap['name']) ?> <code class="small"><?= h($ap['client_id']) ?></code></td>
                  <td style="width:11rem">
                    <select class="form-select form-select-sm" name="access[<?= (int) $ap['id'] ?>]">
                      <?php foreach (['none' => '– bez prístupu –', 'user' => 'používateľ', 'admin' => 'admin appky'] as $v => $l): ?>
                        <option value="<?= $v ?>" <?= ($ap['role'] ?? 'none') === $v ? 'selected' : '' ?>><?= $l ?></option>
                      <?php endforeach ?>
                      <?php if ($ap['role'] && !in_array($ap['role'], ['user', 'admin'], true)): ?>
                        <option value="<?= h($ap['role']) ?>" selected><?= h($ap['role']) ?></option>
                      <?php endif ?>
                    </select>
                  </td></tr>
              <?php endforeach ?>
              <?php if (!$apps): ?><tr><td class="text-body-secondary small">Zatiaľ žiadne aplikácie.</td></tr><?php endif ?>
            </table>
            <button class="btn btn-primary">Uložiť</button>
          </form>
          <?php if (!$isMe): ?>
          <hr>
          <div class="d-flex gap-2">
            <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="user_logout_all"><input type="hidden" name="id" value="<?= (int) $edit['id'] ?>">
              <button class="btn btn-sm btn-outline-secondary">Odhlásiť zo všetkých zariadení</button></form>
            <form method="post" onsubmit="return confirm('Naozaj zmazať používateľa?')"><?= csrf_field() ?><input type="hidden" name="action" value="user_delete"><input type="hidden" name="id" value="<?= (int) $edit['id'] ?>">
              <button class="btn btn-sm btn-outline-danger">Zmazať</button></form>
          </div>
          <?php endif ?>
        </div></div>
      <?php else: ?>
        <p class="text-body-secondary">Klikni na používateľa pre úpravu a nastavenie prístupov.</p>
      <?php endif ?>
      </div>
    </div>
    <?php
}

// =====================================================================
if ($tab === 'apps') {
    $apps = Db::all('SELECT a.*, (SELECT COUNT(*) FROM sso_user_apps ua WHERE ua.app_id = a.id) AS users FROM sso_apps a ORDER BY a.name');
    $editId = (int) ($_GET['app'] ?? 0);
    $edit = $editId ? Db::one('SELECT * FROM sso_apps WHERE id = ?', [$editId]) : null;
    $form = function (?array $a) {
        $isNew = $a === null;
        $a ??= ['id' => 0, 'client_id' => '', 'name' => '', 'url' => '', 'redirect_uris' => '', 'github_repo' => '', 'is_active' => 1];
        ?>
        <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="<?= $isNew ? 'app_add' : 'app_save' ?>"><input type="hidden" name="id" value="<?= (int) $a['id'] ?>">
          <div class="row g-2">
            <div class="col-5"><label class="form-label small mb-0">client_id</label><input class="form-control" name="client_id" value="<?= h($a['client_id']) ?>" placeholder="cloud" required></div>
            <div class="col-7"><label class="form-label small mb-0">Názov</label><input class="form-control" name="name" value="<?= h($a['name']) ?>" placeholder="Cloud"></div>
            <div class="col-12"><label class="form-label small mb-0">Adresa appky (odkaz v prehľade)</label><input class="form-control" name="url" value="<?= h($a['url']) ?>" placeholder="https://example.sk/cloud/"></div>
            <div class="col-12"><label class="form-label small mb-0">Povolené redirect URI (každá na nový riadok)</label>
              <textarea class="form-control font-monospace small" name="redirect_uris" rows="3" placeholder="https://example.sk/cloud/sso_callback.php&#10;cloudapp://sso"><?= h($a['redirect_uris']) ?></textarea></div>
            <div class="col-8"><label class="form-label small mb-0">GitHub repo (nepovinné)</label><input class="form-control" name="github_repo" value="<?= h($a['github_repo']) ?>" placeholder="vlastnik/repo"></div>
            <div class="col-4 d-flex align-items-end"><div class="form-check"><input class="form-check-input" type="checkbox" name="is_active" id="aa<?= (int) $a['id'] ?>" <?= (int) $a['is_active'] ? 'checked' : '' ?>><label class="form-check-label" for="aa<?= (int) $a['id'] ?>">Aktívna</label></div></div>
            <div class="col-12"><button class="btn btn-primary"><?= $isNew ? 'Pridať aplikáciu' : 'Uložiť' ?></button></div>
          </div>
        </form>
        <?php
    };
    ?>
    <div class="row g-4">
      <div class="col-lg-5">
        <div class="list-group mb-4">
          <?php foreach ($apps as $ap): ?>
            <a class="list-group-item list-group-item-action<?= $ap['id'] == $editId ? ' active' : '' ?>" href="<?= h($self(['app' => $ap['id']])) ?>">
              <div class="d-flex justify-content-between"><strong><?= h($ap['name']) ?></strong><span class="small"><?= (int) $ap['users'] ?> použ.</span></div>
              <code class="small"><?= h($ap['client_id']) ?></code> <?= (int) $ap['is_active'] ? '' : '<span class="badge text-bg-secondary">vypnutá</span>' ?>
            </a>
          <?php endforeach ?>
          <?php if (!$apps): ?><div class="list-group-item text-body-secondary">Zatiaľ žiadne aplikácie.</div><?php endif ?>
        </div>
        <div class="card"><div class="card-body"><h2 class="h6">Nová aplikácia</h2><?php $form(null) ?></div></div>
      </div>
      <div class="col-lg-7">
      <?php if ($edit): ?>
        <div class="card shadow-sm"><div class="card-body">
          <h2 class="h5"><?= h($edit['name']) ?></h2>
          <?php $form($edit) ?>
          <hr>
          <h3 class="h6">Údaje do configu appky</h3>
          <pre class="bg-body-tertiary p-2 small mb-2" style="white-space:pre-wrap">'sso' => [
    'auth_url'      => '<?= h(rtrim(base_url(), '/')) ?>',
    'client_id'     => '<?= h($edit['client_id']) ?>',
    'client_secret' => '<span id="sec" data-s="<?= h($edit['secret']) ?>">••••••••••••</span>',
],</pre>
          <button class="btn btn-sm btn-outline-secondary" onclick="const s=document.getElementById('sec');s.textContent=s.dataset.s;this.remove()">Zobraziť secret</button>
          <div class="d-flex gap-2 mt-3">
            <form method="post" onsubmit="return confirm('Vygenerovať nový secret? Starý prestane platiť.')"><?= csrf_field() ?><input type="hidden" name="action" value="app_secret"><input type="hidden" name="id" value="<?= (int) $edit['id'] ?>">
              <button class="btn btn-sm btn-outline-warning">Nový secret</button></form>
            <form method="post" onsubmit="return confirm('Zmazať aplikáciu?')"><?= csrf_field() ?><input type="hidden" name="action" value="app_delete"><input type="hidden" name="id" value="<?= (int) $edit['id'] ?>">
              <button class="btn btn-sm btn-outline-danger">Zmazať</button></form>
          </div>
        </div></div>
      <?php else: ?>
        <p class="text-body-secondary">Vyber aplikáciu vľavo alebo pridaj novú.</p>
      <?php endif ?>
      </div>
    </div>
    <?php
}

// =====================================================================
if ($tab === 'sessions') {
    $rows = Db::all(
        'SELECT s.*, u.username FROM sso_sessions s JOIN sso_users u ON u.id = s.user_id
          WHERE s.revoked = 0 AND s.expires_at > UTC_TIMESTAMP() ORDER BY s.last_seen_at DESC LIMIT 300'
    );
    $log = Db::all('SELECT * FROM sso_login_attempts ORDER BY id DESC LIMIT 50');
    ?>
    <h2 class="h6">Aktívne prihlásenia</h2>
    <table class="table table-sm align-middle">
      <thead><tr><th>Používateľ</th><th>Typ</th><th>IP</th><th>Prihlásený</th><th>Aktívny</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($rows as $s): ?>
        <tr><td><?= h($s['username']) ?></td>
          <td class="small"><?= $s['kind'] === 'app' ? '📱 ' . h($s['device_name']) : '🌐 web' ?> · <?= $s['method'] === 'passkey' ? 'odtlačok' : 'heslo' ?></td>
          <td class="small"><?= h($s['ip']) ?></td>
          <td class="small"><?= h(local_time($s['created_at'])) ?></td>
          <td class="small"><?= h(local_time($s['last_seen_at'])) ?></td>
          <td class="text-end"><form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="session_revoke"><input type="hidden" name="sid" value="<?= h($s['id']) ?>">
            <button class="btn btn-sm btn-outline-secondary">Zrušiť</button></form></td></tr>
      <?php endforeach ?>
      </tbody>
    </table>
    <h2 class="h6 mt-4">Posledné pokusy o prihlásenie</h2>
    <table class="table table-sm small">
      <tbody>
      <?php foreach ($log as $l): ?>
        <tr class="<?= (int) $l['success'] ? '' : 'table-danger' ?>"><td><?= h(local_time($l['created_at'])) ?></td><td><?= h($l['ip']) ?></td>
          <td><?= h($l['username'] ?? '') ?></td><td><?= h($l['method']) ?></td><td><?= (int) $l['success'] ? 'OK' : 'neúspešný' ?></td></tr>
      <?php endforeach ?>
      </tbody>
    </table>
    <?php
}

// =====================================================================
if ($tab === 'update') {
    if (!cfg('update.repo')) {
        echo '<div class="alert alert-info">Nastav <code>update.repo</code> v config.php (napr. <code>vlastnik/sso</code>), aby sa auth vedel aktualizovať z GitHubu.</div>';
    } else {
        $up = new AppUpdater([
            'repo'         => cfg('update.repo'),
            'github_token' => (string) cfg('update.github_token', ''),
            'app_dir'      => __DIR__,
            'pdo'          => Db::pdo(),
            'table_prefix' => 'sso_',
            'preserve'     => ['config.php', 'data/', 'backups/'],
            'backup_dir'   => __DIR__ . '/backups',
        ]);
        echo $up->adminPanel(csrf_token());
    }
    echo '<p class="small text-body-secondary">PHP ' . PHP_VERSION . ' · ' . h(php_uname('s')) . '</p>';
}

View::foot();
