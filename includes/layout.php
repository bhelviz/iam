<?php
declare(strict_types=1);

function page_header(string $title): void
{
    $u = current_user();
    $script = basename($_SERVER['SCRIPT_NAME'] ?? '');
    $nav = [];
    if ($u && !password_change_required($u)) {
        $nav[] = ['dashboard.php', 'My Account', null];
        $nav[] = ['users.php', 'Users', 'users.view'];
        $nav[] = ['roles.php', 'System Roles', 'roles.manage'];
        $nav[] = ['applications.php', 'Applications', 'apps.manage'];
        $nav[] = ['audit.php', 'Audit Log', 'audit.view'];
        $nav[] = ['policy.php', 'Password Policy', null];
    }
    $unread = $u ? (int)q('SELECT COUNT(*) FROM iam_notifications WHERE user_id = ? AND read_at IS NULL', [$u['id']])->fetchColumn() : 0;
    ?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= e($title) ?> · IAM</title>
<link rel="stylesheet" href="assets/style.css">
<script src="assets/app.js" defer></script>
</head>
<body>
<header class="topbar">
  <div class="brand"><span class="logo">IAM</span> <?= e(APP_NAME) ?></div>
  <?php if ($u): ?>
  <div class="userbox">
    <a href="notifications.php" class="bell" title="Notifications">Notifications<?php if ($unread): ?> <span class="badge"><?= $unread ?></span><?php endif; ?></a>
    <span><?= e($u['first_name'] . ' ' . $u['last_name']) ?> (<?= e($u['username']) ?>)</span>
    <form method="post" action="logout.php" class="inline"><?= csrf_field() ?><button class="btn small ghost">Log out</button></form>
  </div>
  <?php endif; ?>
</header>
<?php if ($nav): ?>
<nav class="nav">
  <?php foreach ($nav as [$href, $label, $perm]): if ($perm && !can($perm)) continue; ?>
    <a href="<?= e($href) ?>" class="<?= $script === $href ? 'active' : '' ?>"><?= e($label) ?></a>
  <?php endforeach; ?>
</nav>
<?php endif; ?>
<main class="container">
<?php foreach (take_flashes() as $f): ?>
  <div class="alert <?= e($f['type']) ?>"><?= e($f['msg']) ?></div>
<?php endforeach;
}

function page_footer(): void
{
    ?>
</main>
<footer class="footer">&copy; <?= date('Y') ?> <?= e(APP_NAME) ?></footer>
</body>
</html>
<?php
}

/** Renders the list of policy rules with optional ids for live checking. */
function policy_list(bool $privileged): string
{
    $out = '<ul class="policy">';
    foreach (password_policy_text($privileged) as $line) {
        $out .= '<li>' . e($line) . '</li>';
    }
    return $out . '</ul>';
}

function pagination(int $page, int $pages, array $params): string
{
    if ($pages <= 1) {
        return '';
    }
    $out = '<div class="pager">';
    for ($p = 1; $p <= $pages; $p++) {
        $params['page'] = $p;
        $out .= $p === $page
            ? '<span class="current">' . $p . '</span>'
            : '<a href="?' . e(http_build_query($params)) . '">' . $p . '</a>';
    }
    return $out . '</div>';
}
