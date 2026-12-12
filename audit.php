<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$me = require_perm('audit.view');

$search = trim((string)($_GET['q'] ?? ''));
$action = trim((string)($_GET['action'] ?? ''));
$from   = (string)($_GET['from'] ?? '');
$to     = (string)($_GET['to'] ?? '');
$page   = max(1, (int)($_GET['page'] ?? 1));
$per    = 50;

$where = [];
$params = [];
if ($search !== '') {
    $where[] = '(username LIKE ? OR target LIKE ? OR details LIKE ? OR ip LIKE ?)';
    array_push($params, ...array_fill(0, 4, '%' . $search . '%'));
}
if ($action !== '') {
    $where[] = 'action = ?';
    $params[] = $action;
}
if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $from)) {
    $where[] = 'created_at >= ?';
    $params[] = $from . ' 00:00:00';
}
if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $to)) {
    $where[] = 'created_at <= ?';
    $params[] = $to . ' 23:59:59';
}
$sqlWhere = $where ? 'WHERE ' . implode(' AND ', $where) : '';

$total = (int)q("SELECT COUNT(*) FROM iam_audit_log $sqlWhere", $params)->fetchColumn();
$pages = max(1, (int)ceil($total / $per));
$page  = min($page, $pages);
$offset = ($page - 1) * $per;
$rows = q("SELECT * FROM iam_audit_log $sqlWhere ORDER BY id DESC LIMIT $per OFFSET $offset", $params)->fetchAll();
$actions = q('SELECT DISTINCT action FROM iam_audit_log ORDER BY action')->fetchAll(PDO::FETCH_COLUMN);

page_header('Audit log');
?>
<div class="card">
  <h1>Audit log <span class="muted">(<?= $total ?>)</span></h1>
  <form method="get" class="filters">
    <input name="q" value="<?= e($search) ?>" placeholder="User, target, details, IP">
    <select name="action">
      <option value="">All events</option>
      <?php foreach ($actions as $a): ?><option <?= $a === $action ? 'selected' : '' ?>><?= e($a) ?></option><?php endforeach; ?>
    </select>
    <input type="date" name="from" value="<?= e($from) ?>" title="From">
    <input type="date" name="to" value="<?= e($to) ?>" title="To">
    <button class="btn">Filter</button>
  </form>
  <table class="table">
    <thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Target</th><th>Details</th><th>IP</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): ?>
      <tr>
        <td class="nowrap"><?= e(date('d-M-Y H:i:s', strtotime($r['created_at']))) ?></td>
        <td><?= e($r['username'] ?: '—') ?></td>
        <td><code class="<?= str_contains($r['action'], 'fail') || str_contains($r['action'], 'locked') || str_contains($r['action'], 'denied') ? 'danger' : '' ?>"><?= e($r['action']) ?></code></td>
        <td><?= e($r['target']) ?></td>
        <td class="small"><?= e($r['details']) ?></td>
        <td><?= e($r['ip']) ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$rows): ?><tr><td colspan="6" class="muted">No events.</td></tr><?php endif; ?>
    </tbody>
  </table>
  <?= pagination($page, $pages, ['q' => $search, 'action' => $action, 'from' => $from, 'to' => $to]) ?>
</div>
<?php page_footer();
