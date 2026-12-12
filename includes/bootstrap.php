<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/password_policy.php';
require_once __DIR__ . '/expiry.php';

date_default_timezone_set(APP_TIMEZONE);

// ---------------------------------------------------------------
// Session & security headers (web only)
// ---------------------------------------------------------------
if (PHP_SAPI !== 'cli') {
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_name('IAMSESSID');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();

    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'");
    header('Cache-Control: no-store');
}

// ---------------------------------------------------------------
// Database
// ---------------------------------------------------------------
function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO(
            'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
            DB_USER,
            DB_PASS,
            [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]
        );
    }
    return $pdo;
}

function q(string $sql, array $params = []): PDOStatement
{
    $st = db()->prepare($sql);
    $st->execute($params);
    return $st;
}

function now(): string
{
    return date('Y-m-d H:i:s');
}

// ---------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------
function e(?string $s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirect(string $url): never
{
    header('Location: ' . $url);
    exit;
}

function client_ip(): string
{
    return $_SERVER['REMOTE_ADDR'] ?? 'cli';
}

function flash(string $type, string $msg): void
{
    $_SESSION['flash'][] = ['type' => $type, 'msg' => $msg];
}

function take_flashes(): array
{
    $f = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);
    return $f;
}

function is_post(): bool
{
    return ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';
}

function fmt_dt(?string $dt): string
{
    return $dt ? date('d-M-Y H:i', strtotime($dt)) : '—';
}

// ---------------------------------------------------------------
// CSRF
// ---------------------------------------------------------------
function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf" value="' . e(csrf_token()) . '">';
}

function csrf_check(): void
{
    $t = $_POST['csrf'] ?? '';
    if (!is_string($t) || !hash_equals(csrf_token(), $t)) {
        http_response_code(400);
        exit('Invalid or expired form token. Please go back and reload the page.');
    }
}

// ---------------------------------------------------------------
// Audit
// ---------------------------------------------------------------
function audit(string $action, string $target = '', string $details = '', ?int $userId = null, ?string $username = null): void
{
    $u = current_user();
    q(
        'INSERT INTO iam_audit_log (user_id, username, action, target, details, ip, created_at) VALUES (?,?,?,?,?,?,?)',
        [
            $userId ?? ($u['id'] ?? null),
            $username ?? ($u['username'] ?? ''),
            $action,
            mb_substr($target, 0, 150),
            $details,
            client_ip(),
            now(),
        ]
    );
}

// ---------------------------------------------------------------
// Users, roles & permissions
// ---------------------------------------------------------------
function find_user(int $id): ?array
{
    $u = q('SELECT * FROM iam_users WHERE id = ?', [$id])->fetch();
    return $u ?: null;
}

function user_is_privileged(int $userId): bool
{
    return (bool)q(
        'SELECT 1 FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id WHERE ur.user_id = ? AND r.is_privileged = 1 LIMIT 1',
        [$userId]
    )->fetchColumn();
}

function user_permissions(int $userId): array
{
    return q(
        'SELECT DISTINCT p.code FROM iam_user_roles ur
           JOIN iam_role_permissions rp ON rp.role_id = ur.role_id
           JOIN iam_permissions p ON p.id = rp.permission_id
          WHERE ur.user_id = ?',
        [$userId]
    )->fetchAll(PDO::FETCH_COLUMN);
}

function current_user(): ?array
{
    static $cache = false;
    if ($cache !== false) {
        return $cache;
    }
    if (PHP_SAPI === 'cli' || empty($_SESSION['uid'])) {
        return $cache = null;
    }
    $u = find_user((int)$_SESSION['uid']);
    if (!$u || $u['status'] !== 'active') {
        return $cache = null;
    }
    $u['permissions'] = user_permissions((int)$u['id']);
    $u['privileged']  = user_is_privileged((int)$u['id']);
    return $cache = $u;
}

function can(string $perm): bool
{
    $u = current_user();
    return $u !== null && in_array($perm, $u['permissions'], true);
}

/**
 * Require an authenticated session. Unless $allowPending is true, a user whose
 * password must be changed (first logon, admin reset, expired) is sent to the
 * change-password page.
 */
function require_login(bool $allowPending = false): array
{
    $last = $_SESSION['last_activity'] ?? 0;
    if (!empty($_SESSION['uid']) && $last && time() - $last > SESSION_IDLE_TIMEOUT_MIN * 60) {
        logout_session();
        session_start();
        flash('warning', 'Your session expired after ' . SESSION_IDLE_TIMEOUT_MIN . ' minutes of inactivity.');
        redirect('login.php');
    }
    $u = current_user();
    if (!$u) {
        logout_session();
        redirect('login.php');
    }
    $_SESSION['last_activity'] = time();

    if (!$allowPending && password_change_required($u)) {
        redirect('change_password.php');
    }
    run_daily_expiry_check();
    return $u;
}

function require_perm(string $perm): array
{
    $u = require_login();
    if (!can($perm)) {
        http_response_code(403);
        audit('access.denied', $_SERVER['SCRIPT_NAME'] ?? '', 'Missing permission ' . $perm);
        require __DIR__ . '/layout.php';
        page_header('Access denied');
        echo '<div class="card"><h2>Access denied</h2><p>You do not have the <code>' . e($perm) . '</code> permission.</p></div>';
        page_footer();
        exit;
    }
    return $u;
}

function logout_session(): void
{
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
}

function password_change_required(array $u): bool
{
    return (int)$u['must_change_password'] === 1 || password_days_left($u) <= 0;
}

/** Validates a username. Returns an error message or null. */
function validate_username(string $username): ?string
{
    if (!preg_match('/^[A-Za-z0-9._-]{3,50}$/', $username)) {
        return 'Username must be 3–50 characters: letters, digits, dot, underscore or hyphen.';
    }
    return null;
}
