<?php
declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

$continue = safe_local_path($_GET['continue'] ?? ($_POST['continue'] ?? null));
$appName = (string) ($_GET['app'] ?? '');
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    try {
        $u = Auth::passwordLogin(trim((string) ($_POST['username'] ?? '')), (string) ($_POST['password'] ?? ''));
        if ($u) {
            redirect($continue ?? base_path('index.php'));
        }
        $error = 'Nesprávne meno alebo heslo.';
    } catch (RuntimeException $e) {
        $error = $e->getMessage();
    }
}

$user = Auth::user();

if ($user && $continue) {
    redirect($continue);
}

if (!$user) {
    View::head('Prihlásenie');
    ?>
    <div class="row justify-content-center">
      <div class="col-sm-9 col-md-6 col-lg-4">
        <div class="text-center mb-4">
          <div class="display-6">🔐</div>
          <h1 class="h4 mb-1"><?= h((string) cfg('rp_name', 'Prihlásenie')) ?></h1>
          <?php if ($appName !== ''): ?>
            <div class="text-body-secondary small">Prihlásenie do aplikácie <strong><?= h($appName) ?></strong></div>
          <?php endif ?>
        </div>
        <div class="card shadow-sm"><div class="card-body p-4">
          <button class="btn btn-primary w-100 py-2 mb-1" data-passkey-login data-continue="<?= h($continue ?? '') ?>">
            👆 Prihlásiť odtlačkom
          </button>
          <div id="passkey-msg" class="small mt-2"></div>
          <div class="text-center text-body-secondary small my-3">alebo heslom</div>
          <?php if ($error): ?><div class="alert alert-danger py-2"><?= h($error) ?></div><?php endif ?>
          <form method="post" autocomplete="on">
            <?= csrf_field() ?>
            <input type="hidden" name="continue" value="<?= h($continue ?? '') ?>">
            <input class="form-control mb-2" name="username" placeholder="Používateľské meno" autocomplete="username webauthn" required
                   value="<?= h((string) ($_POST['username'] ?? '')) ?>">
            <input class="form-control mb-3" name="password" type="password" placeholder="Heslo" autocomplete="current-password" required>
            <button class="btn btn-outline-primary w-100">Prihlásiť</button>
          </form>
        </div></div>
        <p class="text-center text-body-secondary small mt-3">Odtlačok si pridáš po prvom prihlásení heslom v profile.</p>
      </div>
    </div>
    <?php
    View::foot(true);
    exit;
}

// Prihlásený – prehľad appiek
$apps = Auth::userApps($user);
$hasPasskey = (int) Db::value('SELECT COUNT(*) FROM sso_passkeys WHERE user_id = ?', [$user['id']]) > 0;

View::head('Moje aplikácie', $user);
?>
<h1 class="h4 mb-3">Moje aplikácie</h1>
<?php if (!$hasPasskey): ?>
  <div class="alert alert-info d-flex justify-content-between align-items-center">
    <span>Ešte nemáš pridaný odtlačok – prihlasovanie bude rýchlejšie.</span>
    <a class="btn btn-sm btn-primary" href="<?= h(base_path('profile.php')) ?>">Pridať odtlačok</a>
  </div>
<?php endif ?>
<?php if (!$apps): ?>
  <p class="text-body-secondary">Zatiaľ nemáš prístup do žiadnej aplikácie.</p>
<?php else: ?>
  <div class="row g-3">
    <?php foreach ($apps as $a): ?>
      <div class="col-sm-6 col-lg-4">
        <a class="card h-100 text-decoration-none shadow-sm" href="<?= h($a['url'] ?: '#') ?>">
          <div class="card-body">
            <h2 class="h6 mb-1"><?= h($a['name']) ?></h2>
            <span class="badge text-bg-light border"><?= h($a['role']) ?></span>
          </div>
        </a>
      </div>
    <?php endforeach ?>
  </div>
<?php endif ?>
<?php
View::foot();
