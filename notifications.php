<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$u = require_login();

if (is_post()) {
    csrf_check();
    q('UPDATE iam_notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL', [now(), $u['id']]);
    redirect('notifications.php');
}

$rows = q('SELECT * FROM iam_notifications WHERE user_id = ? ORDER BY id DESC LIMIT 100', [$u['id']])->fetchAll();

page_header('Notifications');
?>
<div class="card">
  <div class="card-head">
    <h1>Notifications</h1>
    <form method="post"><?= csrf_field() ?><button class="btn small">Mark all as read</button></form>
  </div>
  <?php if (!$rows): ?><p class="muted">No notifications.</p><?php else: ?>
  <table class="table">
    <thead><tr><th>Date</th><th>Message</th><th>E-mailed</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $n): ?>
      <tr class="<?= $n['read_at'] ? '' : 'unread' ?>">
        <td><?= e(fmt_dt($n['created_at'])) ?></td>
        <td><?= e($n['message']) ?></td>
        <td><?= $n['emailed'] ? 'Yes' : 'No' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>
<?php page_footer();
