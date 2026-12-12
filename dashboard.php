<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$u = require_login();
$uid = (int)$u['id'];
$daysLeft = password_days_left($u, $u['privileged']);
$expiresAt = password_expires_at($u, $u['privileged']);

$roles = q(
    'SELECT r.name, r.description, r.is_privileged FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id WHERE ur.user_id = ? ORDER BY r.name',
    [$uid]
)->fetchAll();

$access = q(
    'SELECT a.code, a.name AS app, a.status, ar.name AS role, uar.assigned_at
       FROM iam_user_app_roles uar
       JOIN iam_app_roles ar ON ar.id = uar.app_role_id
       JOIN iam_applications a ON a.id = ar.application_id
      WHERE uar.user_id = ? ORDER BY a.name, ar.name',
    [$uid]
)->fetchAll();

$stats = null;
if (can('users.view')) {
    $stats = q(
        "SELECT COUNT(*) total,
                SUM(status = 'active') active,
                SUM(status = 'disabled') disabled,
                SUM(locked_until IS NOT NULL AND locked_until > ?) locked
           FROM iam_users",
        [now()]
    )->fetch();
    $expiring = 0;
    foreach (q("SELECT u.*, EXISTS(SELECT 1 FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id WHERE ur.user_id = u.id AND r.is_privileged = 1) p FROM iam_users u WHERE status = 'active'")->fetchAll() as $row) {
        if (password_days_left($row, (bool)$row['p']) <= PW_NOTIFY_DAYS_BEFORE) {
            $expiring++;
        }
    }
    $stats['expiring'] = $expiring;
}

page_header('My account');
?>
<?php if ($daysLeft <= PW_NOTIFY_DAYS_BEFORE): ?>
  <div class="alert warning">Your password expires in <?= $daysLeft ?> day(s), on <?= date('d-M-Y H:i', $expiresAt) ?>. <a href="change_password.php">Change it now</a>.</div>
<?php endif; ?>

<?php if ($stats): ?>
<div class="stats">
  <div class="stat"><span><?= (int)$stats['total'] ?></span>Users</div>
  <div class="stat"><span><?= (int)$stats['active'] ?></span>Active</div>
  <div class="stat"><span><?= (int)$stats['disabled'] ?></span>Disabled</div>
  <div class="stat <?= $stats['locked'] ? 'warn' : '' ?>"><span><?= (int)$stats['locked'] ?></span>Locked out</div>
  <div class="stat <?= $stats['expiring'] ? 'warn' : '' ?>"><span><?= (int)$stats['expiring'] ?></span>Passwords expiring ≤ <?= PW_NOTIFY_DAYS_BEFORE ?> days</div>
</div>
<?php endif; ?>

<div class="grid2">
  <div class="card">
    <h2>Profile</h2>
    <table class="kv">
      <tr><th>User ID</th><td><?= e($u['username']) ?></td></tr>
      <tr><th>Name</th><td><?= e($u['first_name'] . ' ' . $u['last_name']) ?></td></tr>
      <tr><th>E-mail</th><td><?= e($u['email'] ?: '—') ?></td></tr>
      <tr><th>Department</th><td><?= e($u['department'] ?: '—') ?></td></tr>
      <tr><th>Account type</th><td><?= $u['privileged'] ? '<span class="tag priv">Privileged</span>' : 'Standard' ?></td></tr>
      <tr><th>Last logon</th><td><?= e(fmt_dt($u['last_login_at'])) ?> from <?= e($u['last_login_ip'] ?? '—') ?></td></tr>
    </table>
  </div>
  <div class="card">
    <h2>Password</h2>
    <table class="kv">
      <tr><th>Last changed</th><td><?= e(fmt_dt($u['password_changed_at'])) ?></td></tr>
      <tr><th>Expires</th><td><?= date('d-M-Y H:i', $expiresAt) ?> (<?= $daysLeft ?> day(s) left)</td></tr>
      <tr><th>Maximum age</th><td><?= password_max_age_days($u['privileged']) ?> days</td></tr>
    </table>
    <p><a class="btn primary" href="change_password.php">Change password</a></p>
  </div>
</div>

<div class="card">
  <h2>My system roles</h2>
  <?php if (!$roles): ?><p class="muted">No IAM system roles assigned.</p><?php else: ?>
  <table class="table">
    <thead><tr><th>Role</th><th>Description</th></tr></thead>
    <tbody>
    <?php foreach ($roles as $r): ?>
      <tr><td><?= e($r['name']) ?> <?= $r['is_privileged'] ? '<span class="tag priv">Privileged</span>' : '' ?></td><td><?= e($r['description']) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<div class="card">
  <h2>My application access</h2>
  <?php if (!$access): ?><p class="muted">You have no application roles.</p><?php else: ?>
  <table class="table">
    <thead><tr><th>Application</th><th>Role</th><th>Granted</th></tr></thead>
    <tbody>
    <?php foreach ($access as $a): ?>
      <tr>
        <td><?= e($a['app']) ?> <span class="muted">(<?= e($a['code']) ?>)</span><?= $a['status'] !== 'active' ? ' <span class="tag">inactive</span>' : '' ?></td>
        <td><?= e($a['role']) ?></td>
        <td><?= e(fmt_dt($a['assigned_at'])) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>
<?php page_footer();
