<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$me = require_perm('users.view');

$search = trim((string)($_GET['q'] ?? ''));
$status = (string)($_GET['status'] ?? '');
$page   = max(1, (int)($_GET['page'] ?? 1));
$per    = 25;

$where = [];
$params = [];
if ($search !== '') {
    $where[] = '(u.username LIKE ? OR u.first_name LIKE ? OR u.last_name LIKE ? OR u.email LIKE ? OR u.department LIKE ?)';
    array_push($params, ...array_fill(0, 5, '%' . $search . '%'));
}
if ($status === 'active' || $status === 'disabled') {
    $where[] = 'u.status = ?';
    $params[] = $status;
} elseif ($status === 'locked') {
    $where[] = 'u.locked_until > ?';
    $params[] = now();
}
$sqlWhere = $where ? 'WHERE ' . implode(' AND ', $where) : '';

$total = (int)q("SELECT COUNT(*) FROM iam_users u $sqlWhere", $params)->fetchColumn();
$pages = max(1, (int)ceil($total / $per));
$page  = min($page, $pages);
$offset = ($page - 1) * $per;

$users = q(
    "SELECT u.*,
            (SELECT GROUP_CONCAT(r.name ORDER BY r.name SEPARATOR ', ') FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id WHERE ur.user_id = u.id) AS roles,
            EXISTS(SELECT 1 FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id WHERE ur.user_id = u.id AND r.is_privileged = 1) AS privileged,
            (SELECT COUNT(*) FROM iam_user_app_roles uar WHERE uar.user_id = u.id) AS app_roles
       FROM iam_users u $sqlWhere ORDER BY u.username LIMIT $per OFFSET $offset",
    $params
)->fetchAll();

page_header('Users');
?>
<div class="card">
  <div class="card-head">
    <h1>Users <span class="muted">(<?= $total ?>)</span></h1>
    <div>
      <a class="btn" href="export_access.php">Export access report (CSV)</a>
      <?php if (can('users.manage')): ?><a class="btn primary" href="user_edit.php">New user</a><?php endif; ?>
    </div>
  </div>
  <form method="get" class="filters">
    <input name="q" value="<?= e($search) ?>" placeholder="Search user ID, name, e-mail, department">
    <select name="status">
      <option value="">All statuses</option>
      <?php foreach (['active' => 'Active', 'disabled' => 'Disabled', 'locked' => 'Locked out'] as $k => $v): ?>
        <option value="<?= $k ?>" <?= $status === $k ? 'selected' : '' ?>><?= $v ?></option>
      <?php endforeach; ?>
    </select>
    <button class="btn">Filter</button>
  </form>
  <table class="table">
    <thead><tr><th>User ID</th><th>Name</th><th>Department</th><th>Status</th><th>System roles</th><th>App roles</th><th>Password expires</th><th>Last logon</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($users as $r):
        $days = password_days_left($r, (bool)$r['privileged']);
        $locked = $r['locked_until'] && strtotime($r['locked_until']) > time(); ?>
      <tr>
        <td><strong><?= e($r['username']) ?></strong><?= $r['privileged'] ? ' <span class="tag priv">Priv</span>' : '' ?></td>
        <td><?= e($r['first_name'] . ' ' . $r['last_name']) ?></td>
        <td><?= e($r['department']) ?></td>
        <td>
          <span class="tag <?= $r['status'] === 'active' ? 'ok' : 'off' ?>"><?= e($r['status']) ?></span>
          <?= $locked ? '<span class="tag warn">locked</span>' : '' ?>
          <?= $r['must_change_password'] ? '<span class="tag">must change pw</span>' : '' ?>
        </td>
        <td><?= e($r['roles'] ?? '—') ?></td>
        <td><?= (int)$r['app_roles'] ?></td>
        <td class="<?= $days <= 0 ? 'danger' : ($days <= PW_NOTIFY_DAYS_BEFORE ? 'warn-text' : '') ?>"><?= $days <= 0 ? 'Expired' : $days . ' day(s)' ?></td>
        <td><?= e(fmt_dt($r['last_login_at'])) ?></td>
        <td><a class="btn small" href="user_edit.php?id=<?= (int)$r['id'] ?>"><?= can('users.manage') || can('access.assign') || can('roles.manage') ? 'Manage' : 'View' ?></a></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$users): ?><tr><td colspan="9" class="muted">No users found.</td></tr><?php endif; ?>
    </tbody>
  </table>
  <?= pagination($page, $pages, ['q' => $search, 'status' => $status]) ?>
</div>
<?php page_footer();
