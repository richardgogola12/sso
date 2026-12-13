<?php
declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

$user = Auth::requireUser();
$uid = (int) $user['id'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $a = $_POST['action'] ?? '';
    if ($a === 'passkey_delete') {
        Db::run('DELETE FROM sso_passkeys WHERE id = ? AND user_id = ?', [(int) post('id'), $uid]);
        flash('Odtlačok/zariadenie odstránené.');
    } elseif ($a === 'passkey_rename') {
        $n = mb_substr(trim(post('name')), 0, 100);
        if ($n !== '') {
            Db::run('UPDATE sso_passkeys SET name = ? WHERE id = ? AND user_id = ?', [$n, (int) post('id'), $uid]);
        }
        flash('Premenované.');
    } elseif ($a === 'password') {
        $cur = post('current');
        $new = post('new');
        if ($user['password_hash'] && !password_verify($cur, $user['password_hash'])) {
            flash('Súčasné heslo nesedí.', 'danger');
        } elseif (mb_strlen($new) < 8) {
            flash('Nové heslo musí mať aspoň 8 znakov.', 'danger');
        } elseif ($new !== post('new2')) {
            flash('Nové heslá sa nezhodujú.', 'danger');
        } else {
            Db::run('UPDATE sso_users SET password_hash = ? WHERE id = ?', [password_hash($new, PASSWORD_DEFAULT), $uid]);
            flash('Heslo zmenené.');
        }
    } elseif ($a === 'profile') {
        Db::run('UPDATE sso_users SET display_name = ?, email = ? WHERE id = ?', [
            mb_substr(trim(post('display_name')), 0, 120) ?: null,
            mb_substr(trim(post('email')), 0, 190) ?: null,
            $uid,
        ]);
        flash('Profil uložený.');
    } elseif ($a === 'session_revoke') {
        $sid = post('sid');
        if (Db::one('SELECT id FROM sso_sessions WHERE id = ? AND user_id = ?', [$sid, $uid])) {
            Auth::revokeSession($sid);
            flash('Zariadenie odhlásené.');
        }
    } elseif ($a === 'session_revoke_others') {
        foreach (Db::all('SELECT id FROM sso_sessions WHERE user_id = ? AND revoked = 0 AND id <> ?', [$uid, $user['session_id']]) as $s) {
            Auth::revokeSession($s['id']);
        }
        flash('Všetky ostatné zariadenia sú odhlásené.');
    }
    redirect(base_path('profile.php'));
}

$passkeys = Db::all('SELECT * FROM sso_passkeys WHERE user_id = ? ORDER BY created_at', [$uid]);
$sessions = Db::all(
    'SELECT * FROM sso_sessions WHERE user_id = ? AND revoked = 0 AND expires_at > UTC_TIMESTAMP() ORDER BY last_seen_at DESC',
    [$uid]
);

View::head('Môj profil', $user);
?>
<h1 class="h4 mb-4">Môj profil</h1>
<div class="row g-4">
  <div class="col-lg-7">
    <div class="card shadow-sm mb-4"><div class="card-body">
      <h2 class="h6">👆 Odtlačky a zariadenia (passkeys)</h2>
      <p class="small text-body-secondary">Pridaj si každé zariadenie, z ktorého sa prihlasuješ (mobil, notebook…).
        Passkey sa často synchronizuje cez Google/Apple účet, takže funguje aj na ďalších tvojich zariadeniach.</p>
      <?php if ($passkeys): ?>
      <table class="table table-sm align-middle">
        <thead><tr><th>Názov</th><th>Pridané</th><th>Naposledy</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($passkeys as $p): ?>
          <tr>
            <td>
              <form method="post" class="d-flex gap-1"><?= csrf_field() ?>
                <input type="hidden" name="action" value="passkey_rename"><input type="hidden" name="id" value="<?= (int) $p['id'] ?>">
                <input class="form-control form-control-sm" name="name" value="<?= h($p['name']) ?>" style="max-width:12rem">
                <button class="btn btn-sm btn-outline-secondary" title="Uložiť názov">✓</button>
              </form>
            </td>
            <td class="small"><?= h(local_time($p['created_at'])) ?></td>
            <td class="small"><?= h(local_time($p['last_used_at'])) ?></td>
            <td class="text-end">
              <form method="post" onsubmit="return confirm('Odstrániť toto zariadenie?')"><?= csrf_field() ?>
                <input type="hidden" name="action" value="passkey_delete"><input type="hidden" name="id" value="<?= (int) $p['id'] ?>">
                <button class="btn btn-sm btn-outline-danger">Odstrániť</button>
              </form>
            </td>
          </tr>
        <?php endforeach ?>
        </tbody>
      </table>
      <?php endif ?>
      <div class="input-group">
        <input id="passkey-name" class="form-control" placeholder="Názov zariadenia (napr. Môj mobil)">
        <button class="btn btn-primary" data-passkey-register>Pridať toto zariadenie</button>
      </div>
      <div id="passkey-msg" class="small mt-2"></div>
    </div></div>

    <div class="card shadow-sm"><div class="card-body">
      <div class="d-flex justify-content-between align-items-center mb-2">
        <h2 class="h6 mb-0">Prihlásené zariadenia</h2>
        <?php if (count($sessions) > 1): ?>
        <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="session_revoke_others">
          <button class="btn btn-sm btn-outline-danger">Odhlásiť všetky ostatné</button></form>
        <?php endif ?>
      </div>
      <table class="table table-sm align-middle mb-0">
        <tbody>
        <?php foreach ($sessions as $s): ?>
          <tr>
            <td>
              <div><?= $s['kind'] === 'app' ? '📱 ' . h($s['device_name'] ?: 'Mobilná appka') : '🌐 ' . h(ua_short($s['user_agent'])) ?>
                <?= $s['id'] === $user['session_id'] ? '<span class="badge text-bg-success">toto</span>' : '' ?></div>
              <div class="small text-body-secondary"><?= h($s['ip']) ?> · <?= $s['method'] === 'passkey' ? 'odtlačok' : 'heslo' ?></div>
            </td>
            <td class="small">aktívne <?= h(local_time($s['last_seen_at'])) ?></td>
            <td class="text-end">
              <?php if ($s['id'] !== $user['session_id']): ?>
              <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="session_revoke">
                <input type="hidden" name="sid" value="<?= h($s['id']) ?>"><button class="btn btn-sm btn-outline-secondary">Odhlásiť</button></form>
              <?php endif ?>
            </td>
          </tr>
        <?php endforeach ?>
        </tbody>
      </table>
    </div></div>
  </div>

  <div class="col-lg-5">
    <div class="card shadow-sm mb-4"><div class="card-body">
      <h2 class="h6">Údaje</h2>
      <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="profile">
        <label class="form-label small mb-0">Používateľské meno</label>
        <input class="form-control mb-2" value="<?= h($user['username']) ?>" disabled>
        <label class="form-label small mb-0">Zobrazované meno</label>
        <input class="form-control mb-2" name="display_name" value="<?= h($user['display_name']) ?>">
        <label class="form-label small mb-0">E-mail</label>
        <input class="form-control mb-3" name="email" type="email" value="<?= h($user['email']) ?>">
        <button class="btn btn-outline-primary">Uložiť</button>
      </form>
    </div></div>
    <div class="card shadow-sm"><div class="card-body">
      <h2 class="h6">Zmena hesla</h2>
      <form method="post"><?= csrf_field() ?><input type="hidden" name="action" value="password">
        <input class="form-control mb-2" type="password" name="current" placeholder="Súčasné heslo" autocomplete="current-password">
        <input class="form-control mb-2" type="password" name="new" placeholder="Nové heslo (min. 8 znakov)" autocomplete="new-password">
        <input class="form-control mb-3" type="password" name="new2" placeholder="Nové heslo znova" autocomplete="new-password">
        <button class="btn btn-outline-primary">Zmeniť heslo</button>
      </form>
    </div></div>
  </div>
</div>
<?php
View::foot(true);

function ua_short(?string $ua): string
{
    $ua = (string) $ua;
    $os = match (true) {
        str_contains($ua, 'Android') => 'Android',
        str_contains($ua, 'iPhone') => 'iPhone',
        str_contains($ua, 'Windows') => 'Windows',
        str_contains($ua, 'Mac OS') => 'Mac',
        str_contains($ua, 'Linux') => 'Linux',
        default => 'Neznáme',
    };
    $br = match (true) {
        str_contains($ua, 'Edg/') => 'Edge',
        str_contains($ua, 'OPR/') => 'Opera',
        str_contains($ua, 'Firefox/') => 'Firefox',
        str_contains($ua, 'Chrome/') => 'Chrome',
        str_contains($ua, 'Safari/') => 'Safari',
        default => 'prehliadač',
    };
    return "$br · $os";
}
