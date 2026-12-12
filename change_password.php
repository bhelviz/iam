<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$u = require_login(true);
$forced = password_change_required($u);
$errors = [];
$minAgeBlock = password_min_age_block($u);

if (is_post()) {
    csrf_check();
    $current = (string)($_POST['current_password'] ?? '');
    $new     = (string)($_POST['new_password'] ?? '');
    $confirm = (string)($_POST['confirm_password'] ?? '');

    if (!password_verify($current, $u['password_hash'])) {
        $errors[] = 'Your current password is incorrect.';
        audit('password.change_failed', $u['username'], 'Wrong current password');
    } elseif ($minAgeBlock) {
        $errors[] = 'Minimum password age is ' . PW_MIN_AGE_DAYS . ' day. You can change your password again after ' . fmt_dt($minAgeBlock) . '.';
    } elseif ($new !== $confirm) {
        $errors[] = 'The new password and confirmation do not match.';
    } else {
        $errors = validate_password_rules($new, $u, $u['privileged']);
        if (!$errors && password_in_history((int)$u['id'], $new)) {
            $errors[] = 'Must not be the same as any of your last ' . PW_HISTORY_COUNT . ' passwords.';
        }
        if (!$errors) {
            set_user_password((int)$u['id'], $new, false);
            session_regenerate_id(true);
            audit('password.changed', $u['username'], $forced ? 'Forced change' : 'Voluntary change');
            flash('success', 'Your password has been changed. It will expire in ' . password_max_age_days($u['privileged']) . ' days.');
            redirect('dashboard.php');
        }
        audit('password.change_failed', $u['username'], 'Policy violation');
    }
}

page_header('Change password');
?>
<div class="card narrow">
  <h1>Change password</h1>
  <?php if ($forced): ?>
    <div class="alert warning">
      <?= (int)$u['must_change_password'] === 1
          ? 'You must change your password before you can continue.'
          : 'Your password has expired. Set a new password to continue.' ?>
    </div>
  <?php elseif ($minAgeBlock): ?>
    <div class="alert info">Your password was changed recently. Under the minimum password age rule you can change it again after <?= e(fmt_dt($minAgeBlock)) ?>.</div>
  <?php endif; ?>

  <?php if ($errors): ?>
    <div class="alert error"><strong>The password was not changed:</strong><ul><?php foreach ($errors as $er): ?><li><?= e($er) ?></li><?php endforeach; ?></ul></div>
  <?php endif; ?>

  <form method="post" autocomplete="off" id="pw-form"
        data-min="<?= password_min_length($u['privileged']) ?>"
        data-specials="<?= e(PW_SPECIAL_CHARS) ?>"
        data-names="<?= e(strtolower(implode(' ', [$u['first_name'], $u['last_name'], $u['username']]))) ?>">
    <?= csrf_field() ?>
    <label>Current password
      <input type="password" name="current_password" required maxlength="64" autocomplete="current-password">
    </label>
    <label>New password
      <input type="password" name="new_password" id="new_password" required maxlength="64" autocomplete="new-password">
    </label>
    <label>Confirm new password
      <input type="password" name="confirm_password" id="confirm_password" required maxlength="64" autocomplete="new-password">
    </label>
    <ul class="checklist" id="pw-checks"></ul>
    <button class="btn primary">Change password</button>
    <?php if (!$forced): ?><a href="dashboard.php" class="btn ghost">Cancel</a><?php endif; ?>
  </form>

  <h3>Password policy</h3>
  <?= policy_list($u['privileged']) ?>
</div>
<?php page_footer();
