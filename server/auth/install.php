<?php
declare(strict_types=1);

/** Prvá inštalácia: vytvorí tabuľky a prvého administrátora. Potom sa sama zamkne. */
require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/lib/AppUpdater.php';

$updater = new AppUpdater([
    'repo' => (string) cfg('update.repo', 'x/x'), 'app_dir' => __DIR__, 'pdo' => Db::pdo(),
    'table_prefix' => 'sso_', 'backup_dir' => __DIR__ . '/backups',
]);

try {
    $ran = $updater->migrate();
} catch (Throwable $e) {
    exit('Chyba pri vytváraní tabuliek: ' . h($e->getMessage()));
}

$hasUsers = (int) Db::value('SELECT COUNT(*) FROM sso_users') > 0;
if ($hasUsers) {
    View::head('Inštalácia');
    echo '<div class="alert alert-success">Inštalácia je hotová' . ($ran ? ' (doplnené tabuľky: ' . h(implode(', ', $ran)) . ')' : '')
        . '. Súbor <code>install.php</code> môžeš zmazať.</div><a class="btn btn-primary" href="' . h(base_path('index.php')) . '">Prihlásiť sa</a>';
    View::foot();
    exit;
}

$err = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $un = trim(post('username'));
    $pw = post('password');
    if (!preg_match('/^[A-Za-z0-9._@-]{3,64}$/', $un)) {
        $err = 'Meno: 3–64 znakov (písmená, čísla, . _ - @).';
    } elseif (mb_strlen($pw) < 8) {
        $err = 'Heslo musí mať aspoň 8 znakov.';
    } else {
        Db::run(
            'INSERT INTO sso_users (username, display_name, email, password_hash, is_admin) VALUES (?,?,?,?,1)',
            [$un, trim(post('display_name')) ?: null, trim(post('email')) ?: null, password_hash($pw, PASSWORD_DEFAULT)]
        );
        Auth::startSession((int) Db::pdo()->lastInsertId(), 'password');
        flash('Administrátor vytvorený. Teraz si pridaj odtlačok a potom zmaž install.php.');
        redirect(base_path('profile.php'));
    }
}

View::head('Inštalácia SSO');
?>
<div class="row justify-content-center"><div class="col-md-6 col-lg-5">
  <h1 class="h4 mb-3">Inštalácia – prvý administrátor</h1>
  <p class="small text-body-secondary">Tabuľky v databáze sú pripravené<?= $ran ? ' (' . h(implode(', ', $ran)) . ')' : '' ?>.</p>
  <?php if ($err): ?><div class="alert alert-danger"><?= h($err) ?></div><?php endif ?>
  <form method="post" class="card card-body shadow-sm"><?= csrf_field() ?>
    <input class="form-control mb-2" name="username" placeholder="Prihlasovacie meno" required value="<?= h((string) ($_POST['username'] ?? '')) ?>">
    <input class="form-control mb-2" name="display_name" placeholder="Zobrazované meno">
    <input class="form-control mb-2" name="email" type="email" placeholder="E-mail">
    <input class="form-control mb-3" name="password" type="password" placeholder="Heslo (min. 8 znakov)" required autocomplete="new-password">
    <button class="btn btn-primary">Vytvoriť a prihlásiť</button>
  </form>
</div></div>
<?php
View::foot();
