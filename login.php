<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

if (current_user()) {
    redirect('dashboard.php');
}

$error = null;
$username = '';

if (is_post()) {
    csrf_check();
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $captcha  = strtoupper(trim((string)($_POST['captcha'] ?? '')));

    // Captcha is single-use and time limited
    $expected = $_SESSION['captcha'] ?? null;
    unset($_SESSION['captcha']);

    if (!$expected || time() - $expected['time'] > CAPTCHA_TTL_SEC || !hash_equals($expected['code'], $captcha)) {
        $error = 'The captcha code was incorrect or has expired. Please try again.';
        audit('login.captcha_failed', $username, '', null, $username);
    } elseif ($username === '' || $password === '') {
        $error = 'Please enter your user ID and password.';
    } else {
        $u = q('SELECT * FROM iam_users WHERE username = ?', [$username])->fetch();

        if (!$u) {
            password_hash($password, PASSWORD_DEFAULT); // equalise response time for unknown IDs
            $error = 'Invalid user ID or password.';
            audit('login.failed', $username, 'Unknown user ID', null, $username);
        } elseif ($u['status'] !== 'active') {
            $error = 'This account is disabled. Please contact your administrator.';
            audit('login.failed', $username, 'Account disabled', (int)$u['id'], $username);
        } elseif ($u['locked_until'] && strtotime($u['locked_until']) > time()) {
            $mins = (int)ceil((strtotime($u['locked_until']) - time()) / 60);
            $error = "This account is locked because of too many invalid logon attempts. Try again in $mins minute(s) or contact your administrator.";
            audit('login.failed', $username, 'Account locked', (int)$u['id'], $username);
        } else {
            // Lockout period over: start counting afresh
            if ($u['locked_until']) {
                q('UPDATE iam_users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [$u['id']]);
                $u['failed_attempts'] = 0;
            }

            if (password_verify($password, $u['password_hash'])) {
                if (password_needs_rehash($u['password_hash'], PASSWORD_DEFAULT)) {
                    q('UPDATE iam_users SET password_hash = ? WHERE id = ?', [password_hash($password, PASSWORD_DEFAULT), $u['id']]);
                }
                q(
                    'UPDATE iam_users SET failed_attempts = 0, locked_until = NULL, last_login_at = ?, last_login_ip = ? WHERE id = ?',
                    [now(), client_ip(), $u['id']]
                );
                session_regenerate_id(true);
                $_SESSION['uid'] = (int)$u['id'];
                $_SESSION['last_activity'] = time();
                unset($_SESSION['csrf']);
                audit('login.success', $username, '', (int)$u['id'], $username);

                if (password_change_required($u)) {
                    flash('warning', (int)$u['must_change_password'] === 1
                        ? 'You must set a new password before continuing.'
                        : 'Your password has expired. Please set a new password.');
                    redirect('change_password.php');
                }
                redirect('dashboard.php');
            }

            $attempts = (int)$u['failed_attempts'] + 1;
            if ($attempts >= LOCKOUT_THRESHOLD) {
                $until = date('Y-m-d H:i:s', time() + LOCKOUT_DURATION_MIN * 60);
                q('UPDATE iam_users SET failed_attempts = ?, locked_until = ? WHERE id = ?', [$attempts, $until, $u['id']]);
                audit('account.locked', $username, "Locked until $until after $attempts invalid attempts", (int)$u['id'], $username);
                $error = 'Too many invalid logon attempts. The account is locked for ' . LOCKOUT_DURATION_MIN . ' minutes.';
            } else {
                q('UPDATE iam_users SET failed_attempts = ? WHERE id = ?', [$attempts, $u['id']]);
                audit('login.failed', $username, "Wrong password (attempt $attempts)", (int)$u['id'], $username);
                $left = LOCKOUT_THRESHOLD - $attempts;
                $error = 'Invalid user ID or password.' . ($left <= 3 ? " $left attempt(s) left before the account is locked." : '');
            }
        }
    }
}

page_header('Log in');
?>
<div class="login-wrap">
  <div class="card login">
    <h1>Sign in</h1>
    <p class="muted">Use your organisation user ID.</p>
    <?php if ($error): ?><div class="alert error"><?= e($error) ?></div><?php endif; ?>
    <form method="post" autocomplete="off">
      <?= csrf_field() ?>
      <label>User ID
        <input name="username" value="<?= e($username) ?>" required maxlength="50" autofocus>
      </label>
      <label>Password
        <input type="password" name="password" required maxlength="64" autocomplete="current-password">
      </label>
      <label>Security code</label>
      <div class="captcha-row">
        <img src="captcha.php?<?= time() ?>" alt="Captcha image" id="captcha-img" width="200" height="60">
        <button type="button" class="btn ghost small" id="captcha-refresh" title="New code">New code</button>
      </div>
      <input name="captcha" required maxlength="<?= CAPTCHA_LENGTH ?>" placeholder="Enter the characters shown" autocomplete="off" class="captcha-input">
      <button class="btn primary block">Log in</button>
    </form>
    <p class="muted small">Accounts are locked for <?= LOCKOUT_DURATION_MIN ?> minutes after <?= LOCKOUT_THRESHOLD ?> invalid attempts. Forgotten your password? Contact your IAM administrator.</p>
  </div>
</div>
<?php page_footer();
