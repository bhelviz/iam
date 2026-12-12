<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$me = require_perm('apps.manage');
$appId = (int)($_GET['id'] ?? 0);
$app = $appId ? q('SELECT * FROM iam_applications WHERE id = ?', [$appId])->fetch() : null;
if ($appId && !$app) {
    flash('error', 'Application not found.');
    redirect('applications.php');
}
$errors = [];

if (is_post()) {
    csrf_check();
    $action = (string)($_POST['action'] ?? '');

    if ($action === 'save_app') {
        $code   = strtoupper(trim((string)($_POST['code'] ?? '')));
        $name   = trim((string)($_POST['name'] ?? ''));
        $desc   = trim((string)($_POST['description'] ?? ''));
        $owner  = trim((string)($_POST['owner'] ?? ''));
        $status = ($_POST['status'] ?? 'active') === 'inactive' ? 'inactive' : 'active';
        if (!preg_match('/^[A-Z0-9_-]{2,30}$/', $code)) $errors[] = 'Code must be 2–30 characters: A–Z, 0–9, _ or -.';
        if ($name === '' || mb_strlen($name) > 100) $errors[] = 'Name is required (max 100 characters).';
        if (mb_strlen($desc) > 255 || mb_strlen($owner) > 100) $errors[] = 'Description or owner is too long.';
        if (q('SELECT 1 FROM iam_applications WHERE code = ? AND id <> ?', [$code, $appId])->fetchColumn()) $errors[] = 'That application code is already used.';
        if (!$errors) {
            if ($app) {
                q('UPDATE iam_applications SET code = ?, name = ?, description = ?, owner = ?, status = ? WHERE id = ?', [$code, $name, $desc, $owner, $status, $appId]);
                audit('app.updated', $code, "Status: $status");
            } else {
                q('INSERT INTO iam_applications (code, name, description, owner, status, created_at) VALUES (?,?,?,?,?,?)', [$code, $name, $desc, $owner, $status, now()]);
                $appId = (int)db()->lastInsertId();
                audit('app.created', $code);
            }
            flash('success', 'Application saved.');
            redirect('applications.php?id=' . $appId);
        }
    }

    if ($app && $action === 'delete_app') {
        q('DELETE FROM iam_applications WHERE id = ?', [$appId]);
        audit('app.deleted', $app['code'], 'All roles and assignments removed');
        flash('success', 'Application deleted.');
        redirect('applications.php');
    }

    if ($app && $action === 'save_role') {
        $rid  = (int)($_POST['role_id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $desc = trim((string)($_POST['description'] ?? ''));
        if ($name === '' || mb_strlen($name) > 60) $errors[] = 'Role name is required (max 60 characters).';
        if (mb_strlen($desc) > 255) $errors[] = 'Description is too long.';
        if (q('SELECT 1 FROM iam_app_roles WHERE application_id = ? AND name = ? AND id <> ?', [$appId, $name, $rid])->fetchColumn()) {
            $errors[] = 'This application already has a role with that name.';
        }
        if (!$errors) {
            if ($rid) {
                q('UPDATE iam_app_roles SET name = ?, description = ? WHERE id = ? AND application_id = ?', [$name, $desc, $rid, $appId]);
                audit('approle.updated', $app['code'] . ' / ' . $name);
            } else {
                q('INSERT INTO iam_app_roles (application_id, name, description, created_at) VALUES (?,?,?,?)', [$appId, $name, $desc, now()]);
                audit('approle.created', $app['code'] . ' / ' . $name);
            }
            flash('success', 'Application role saved.');
            redirect('applications.php?id=' . $appId);
        }
    }

    if ($app && $action === 'delete_role') {
        $rid = (int)($_POST['role_id'] ?? 0);
        $r = q('SELECT name FROM iam_app_roles WHERE id = ? AND application_id = ?', [$rid, $appId])->fetchColumn();
        if ($r !== false) {
            q('DELETE FROM iam_app_roles WHERE id = ?', [$rid]);
            audit('approle.deleted', $app['code'] . ' / ' . $r, 'Assignments removed');
            flash('success', 'Application role deleted.');
        }
        redirect('applications.php?id=' . $appId);
    }

    if ($app && $action === 'revoke' && can('access.assign')) {
        $rid = (int)($_POST['role_id'] ?? 0);
        $uid = (int)($_POST['user_id'] ?? 0);
        $row = q(
            'SELECT u.username, ar.name FROM iam_user_app_roles uar JOIN iam_users u ON u.id = uar.user_id JOIN iam_app_roles ar ON ar.id = uar.app_role_id
              WHERE uar.user_id = ? AND uar.app_role_id = ? AND ar.application_id = ?',
            [$uid, $rid, $appId]
        )->fetch();
        if ($row) {
            q('DELETE FROM iam_user_app_roles WHERE user_id = ? AND app_role_id = ?', [$uid, $rid]);
            audit('access.revoked', $row['username'], 'Application role: ' . $app['code'] . ' / ' . $row['name']);
            flash('success', 'Access revoked.');
        }
        redirect('applications.php?id=' . $appId);
    }
}

// re-fill the application form only after a failed application save
$af = (is_post() && ($_POST['action'] ?? '') === 'save_app') ? $_POST : [];

page_header($app ? 'Application ' . $app['code'] : 'Applications');

if (!$app):
    $apps = q(
        'SELECT a.*, (SELECT COUNT(*) FROM iam_app_roles ar WHERE ar.application_id = a.id) roles,
                (SELECT COUNT(DISTINCT uar.user_id) FROM iam_user_app_roles uar JOIN iam_app_roles ar ON ar.id = uar.app_role_id WHERE ar.application_id = a.id) users
           FROM iam_applications a ORDER BY a.name'
    )->fetchAll();
?>
<div class="card">
  <h1>Applications</h1>
  <p class="muted">Register the applications whose access is governed here, define each application's roles, then grant those roles to users from the user page.</p>
  <table class="table">
    <thead><tr><th>Code</th><th>Name</th><th>Owner</th><th>Status</th><th>Roles</th><th>Users</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($apps as $a): ?>
      <tr>
        <td><strong><?= e($a['code']) ?></strong></td><td><?= e($a['name']) ?><br><small class="muted"><?= e($a['description']) ?></small></td>
        <td><?= e($a['owner']) ?></td>
        <td><span class="tag <?= $a['status'] === 'active' ? 'ok' : 'off' ?>"><?= e($a['status']) ?></span></td>
        <td><?= (int)$a['roles'] ?></td><td><?= (int)$a['users'] ?></td>
        <td><a class="btn small" href="?id=<?= (int)$a['id'] ?>">Manage</a></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$apps): ?><tr><td colspan="7" class="muted">No applications registered yet.</td></tr><?php endif; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>

<?php if ($errors): ?><div class="alert error"><ul><?php foreach ($errors as $er): ?><li><?= e($er) ?></li><?php endforeach; ?></ul></div><?php endif; ?>

<?php if ($app): ?><p><a href="applications.php">&larr; All applications</a></p><?php endif; ?>
<div class="card">
  <h2><?= $app ? 'Application details' : 'Register application' ?></h2>
  <form method="post">
    <?= csrf_field() ?><input type="hidden" name="action" value="save_app">
    <div class="row2">
      <label>Code <input name="code" value="<?= e($af['code'] ?? $app['code'] ?? '') ?>" required maxlength="30" placeholder="e.g. HRMS"></label>
      <label>Name <input name="name" value="<?= e($af['name'] ?? $app['name'] ?? '') ?>" required maxlength="100"></label>
    </div>
    <label>Description <input name="description" value="<?= e($af['description'] ?? $app['description'] ?? '') ?>" maxlength="255"></label>
    <div class="row2">
      <label>Owner <input name="owner" value="<?= e($af['owner'] ?? $app['owner'] ?? '') ?>" maxlength="100"></label>
      <label>Status
        <select name="status">
          <?php $st = $af['status'] ?? $app['status'] ?? 'active'; ?>
          <option value="active" <?= $st === 'active' ? 'selected' : '' ?>>Active</option>
          <option value="inactive" <?= $st === 'inactive' ? 'selected' : '' ?>>Inactive</option>
        </select>
      </label>
    </div>
    <button class="btn primary"><?= $app ? 'Save' : 'Register application' ?></button>
  </form>
  <?php if ($app): ?>
  <form method="post" class="inline right" data-confirm="Delete <?= e($app['code']) ?> with all its roles and user assignments?"><?= csrf_field() ?><input type="hidden" name="action" value="delete_app"><button class="btn danger">Delete application</button></form>
  <?php endif; ?>
</div>

<?php if ($app):
    $roles = q('SELECT ar.*, (SELECT COUNT(*) FROM iam_user_app_roles uar WHERE uar.app_role_id = ar.id) members FROM iam_app_roles ar WHERE ar.application_id = ? ORDER BY ar.name', [$appId])->fetchAll();
    $members = q(
        'SELECT u.id uid, u.username, u.first_name, u.last_name, u.status, ar.id rid, ar.name role, uar.assigned_at, g.username granted_by
           FROM iam_user_app_roles uar JOIN iam_app_roles ar ON ar.id = uar.app_role_id JOIN iam_users u ON u.id = uar.user_id
           LEFT JOIN iam_users g ON g.id = uar.assigned_by
          WHERE ar.application_id = ? ORDER BY ar.name, u.username',
        [$appId]
    )->fetchAll();
    $editRole = null;
    foreach ($roles as $r) { if ((int)$r['id'] === (int)($_GET['role'] ?? 0)) $editRole = $r; }
?>
<div class="card">
  <h2>Application roles</h2>
  <table class="table">
    <thead><tr><th>Role</th><th>Description</th><th>Members</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($roles as $r): ?>
      <tr>
        <td><strong><?= e($r['name']) ?></strong></td><td><?= e($r['description']) ?></td><td><?= (int)$r['members'] ?></td>
        <td class="nowrap">
          <a class="btn small" href="?id=<?= $appId ?>&amp;role=<?= (int)$r['id'] ?>#roleform">Edit</a>
          <form method="post" class="inline" data-confirm="Delete role <?= e($r['name']) ?>? <?= (int)$r['members'] ?> user(s) will lose it."><?= csrf_field() ?><input type="hidden" name="action" value="delete_role"><input type="hidden" name="role_id" value="<?= (int)$r['id'] ?>"><button class="btn small danger">Delete</button></form>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$roles): ?><tr><td colspan="4" class="muted">No roles defined.</td></tr><?php endif; ?>
    </tbody>
  </table>
  <h3 id="roleform"><?= $editRole ? 'Edit role' : 'Add role' ?></h3>
  <form method="post" class="row3">
    <?= csrf_field() ?><input type="hidden" name="action" value="save_role"><input type="hidden" name="role_id" value="<?= (int)($editRole['id'] ?? 0) ?>">
    <input name="name" value="<?= e($editRole['name'] ?? '') ?>" placeholder="Role name, e.g. Approver" required maxlength="60">
    <input name="description" value="<?= e($editRole['description'] ?? '') ?>" placeholder="Description" maxlength="255">
    <button class="btn primary"><?= $editRole ? 'Save role' : 'Add role' ?></button>
  </form>
</div>

<div class="card">
  <h2>Users with access</h2>
  <table class="table">
    <thead><tr><th>User</th><th>Role</th><th>Granted</th><th>Granted by</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($members as $m): ?>
      <tr>
        <td><a href="user_edit.php?id=<?= (int)$m['uid'] ?>"><?= e($m['username']) ?></a> — <?= e($m['first_name'] . ' ' . $m['last_name']) ?><?= $m['status'] !== 'active' ? ' <span class="tag off">disabled</span>' : '' ?></td>
        <td><?= e($m['role']) ?></td><td><?= e(fmt_dt($m['assigned_at'])) ?></td><td><?= e($m['granted_by'] ?? '—') ?></td>
        <td><?php if (can('access.assign')): ?>
          <form method="post" class="inline" data-confirm="Revoke this access?"><?= csrf_field() ?><input type="hidden" name="action" value="revoke"><input type="hidden" name="role_id" value="<?= (int)$m['rid'] ?>"><input type="hidden" name="user_id" value="<?= (int)$m['uid'] ?>"><button class="btn small warn">Revoke</button></form>
        <?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$members): ?><tr><td colspan="5" class="muted">No users have access yet. Grant roles from a user's page.</td></tr><?php endif; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>
<?php page_footer();
