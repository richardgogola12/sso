<?php
declare(strict_types=1);

final class View
{
    public static function head(string $title, ?array $user = null): void
    {
        $flash = flash();
        $csrf = h(csrf_token());
        $nav = '';
        if ($user) {
            $nav = '<nav class="navbar navbar-expand bg-body-tertiary border-bottom mb-4"><div class="container">'
                . '<a class="navbar-brand fw-semibold" href="' . h(base_path('index.php')) . '">🔐 ' . h((string) cfg('rp_name', 'SSO')) . '</a>'
                . '<div class="navbar-nav ms-auto">'
                . '<a class="nav-link" href="' . h(base_path('profile.php')) . '">' . h($user['display_name'] ?: $user['username']) . '</a>'
                . ((int) $user['is_admin'] ? '<a class="nav-link" href="' . h(base_path('admin.php')) . '">Administrácia</a>' : '')
                . '<a class="nav-link" href="' . h(base_path('logout.php')) . '">Odhlásiť</a>'
                . '</div></div></nav>';
        }
        echo '<!doctype html><html lang="sk" data-bs-theme="auto"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<meta name="csrf" content="' . $csrf . '">'
            . '<meta name="base" content="' . h(base_path()) . '">'
            . '<title>' . h($title) . '</title>'
            . '<link rel="manifest" href="' . h(base_path('manifest.webmanifest')) . '">'
            . '<meta name="theme-color" content="#0d6efd">'
            . '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">'
            . '<script>(()=>{const m=matchMedia("(prefers-color-scheme: dark)");document.documentElement.dataset.bsTheme=m.matches?"dark":"light"})()</script>'
            . '</head><body>' . $nav . '<main class="container pb-5' . ($user ? '' : ' py-5') . '">';
        if ($flash) {
            echo '<div class="alert alert-' . h($flash['type']) . '">' . h($flash['msg']) . '</div>';
        }
    }

    public static function foot(bool $webauthnJs = false): void
    {
        echo '</main>';
        if ($webauthnJs) {
            echo '<script src="' . h(base_path('assets/webauthn.js')) . '?v=2"></script>';
        }
        echo '</body></html>';
    }
}
