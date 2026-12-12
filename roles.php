<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$me = require_perm('roles.manage');
$perms = q('SELECT * FROM iam_permissions ORDER BY code')->fetchAll();
$editId = (int)($_GET['edit'] ?? 0);
$errors = [];

if (is_post()) {
    csrf_check();
    $action = (string)($_POST['action'] ?? '');
    $rid = (int)($_POST['id'] ?? 0);
    $role = $rid ? q('SELECT * FROM iam_roles WHERE id = ?', [$rid])->fetch() : null;

    if ($action === 'save') {
        $name = trim((string)($_POST['name'] ?? ''));
        $desc = trim((string)($_POST['description'] ?? ''));
        $priv = !empty($_POST['is_privileged']) ? 1 : 0;
        $permIds = array_map('intval', (array)($_POST['perms'] ?? []));
        $validPerms = array_column($perms, 'code', 'id');
        $permIds = array_values(array_filter($permIds, fn($p) => isset($validPerms[$p])));

        if ($name === '' || mb_strlen($name) > 60) $errors[] = 'Role name is required (max 60 characters).';
        if (mb_strlen($desc) > 255) $errors[] = 'Description is too long.';
        if (q('SELECT 1 FROM iam_roles WHERE name = ? AND id <> ?', [$name, $rid])->fetchColumn()) $errors[] = 'A role with that name already exists.';
        if ($role && $role['is_system'] && $role['name'] !== $name) $errors[] = 'Built-in roles cannot be renamed.';
        if ($role && $role['is_system'] && $role['name'] === 'Administrator' && count($permIds) !== count($perms)) {
            $errors[] = 'The built-in Administrator role must keep all permissions.';
        }

        if (!$errors) {
            db()->beginTransaction();
            if ($role) {
                q('UPDATE iam_roles SET name = ?, description = ?, is_privileged = ? WHERE id = ?', [$name, $desc, $priv, $rid]);
                q('DELETE FROM iam_role_permissions WHERE role_id = ?', [$rid]);
            } else {
                q('INSERT INTO iam_roles (name, description, is_privileged, created_at) VALUES (?,?,?,?)', [$name, $desc, $priv, now()]);
                $rid = (int)db()->lastInsertId();
            }
            foreach ($permIds as $p) {
                q('INSERT INTO iam_role_permissions (role_id, permission_id) VALUES (?,?)', [$rid, $p]);
            }
            db()->commit();
            $permList = implode(', ', array_map(fn($p) => $validPerms[$p], $permIds));
            audit($role ? 'sysrole.updated' : 'sysrole.created', $name, "Privileged: $priv; permissions: $permList");
            if ($priv && (!$role || !$role['is_privileged'])) {
                // existing holders become privileged: require a new (12-char) password
                q('UPDATE iam_users SET must_change_password = 1 WHERE id IN (SELECT user_id FROM iam_user_roles WHERE role_id = ?)', [$rid]);
            }
            flash('success', 'Role saved.');
            redirect('roles.php');
        }
        $editId = $rid;
    }

    if ($action === 'delete' && $role) {
        if ($role['is_system']) {
            flash('error', 'Built-in roles cannot be deleted.');
        } else {
            q('DELETE FROM iam_roles WHERE id = ?', [$rid]);
            audit('sysrole.deleted', $role['name']);
            flash('success', 'Role deleted.');
        }
        redirect('roles.php');
    }
}

$roles = q(
    'SELECT r.*, (SELECT COUNT(*) FROM iam_user_roles ur WHERE ur.role_id = r.id) members,
            (SELECT GROUP_CONCAT(p.code ORDER BY p.code SEPARATOR \', \') FROM iam_role_permissions rp JOIN iam_permissions p ON p.id = rp.permission_id WHERE rp.role_id = r.id) perms
       FROM iam_roles r ORDER BY r.name'
)->fetchAll();

$edit = $editId ? q('SELECT * FROM iam_roles WHERE id = ?', [$editId])->fetch() : null;
$editPerms = $edit ? array_map('intval', q('SELECT permission_id FROM iam_role_permissions WHERE role_id = ?', [$editId])->fetchAll(PDO::FETCH_COLUMN)) : [];
if (is_post() && $errors) {
    $edit = ['id' => $editId, 'name' => $_POST['name'] ?? '', 'description' => $_POST['description'] ?? '',
             'is_privileged' => !empty($_POST['is_privileged']), 'is_system' => $edit['is_system'] ?? 0];
    $editPerms = array_map('intval', (array)($_POST['perms'] ?? []));
}

page_header('System roles');
?>
<div class="card">
  <h1>System roles</h1>
  <p class="muted">System roles control what a user can do in this IAM console. Roles marked <span class="tag priv">Privileged</span> are administrator/root accounts: their passwords need at least <?= PW_MIN_LENGTH_PRIVILEGED ?> characters and expire after <?= PW_MAX_AGE_DAYS_PRIVILEGED ?> days.</p>
  <table class="table">
    <thead><tr><th>Role</th><th>Description</th><th>Permissions</th><th>Members</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($roles as $r): ?>
      <tr>
        <td><strong><?= e($r['name']) ?></strong> <?= $r['is_privileged'] ? '<span class="tag priv">Privileged</span>' : '' ?> <?= $r['is_system'] ? '<span class="tag">built-in</span>' : '' ?></td>
        <td><?= e($r['description']) ?></td>
        <td class="small"><?= e($r['perms'] ?? '—') ?></td>
        <td><?= (int)$r['members'] ?></td>
        <td class="nowrap">
          <a class="btn small" href="?edit=<?= (int)$r['id'] ?>#form">Edit</a>
          <?php if (!$r['is_system']): ?>
          <form method="post" class="inline" data-confirm="Delete role <?= e($r['name']) ?>? Members lose it."><?= csrf_field() ?><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= (int)$r['id'] ?>"><button class="btn small danger">Delete</button></form>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>

<div class="card" id="form">
  <h2><?= $edit ? 'Edit role: ' . e($edit['name']) : 'New role' ?></h2>
  <?php if ($errors): ?><div class="alert error"><ul><?php foreach ($errors as $er): ?><li><?= e($er) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
  <form method="post">
    <?= csrf_field() ?><input type="hidden" name="action" value="save"><input type="hidden" name="id" value="<?= (int)($edit['id'] ?? 0) ?>">
    <div class="row2">
      <label>Name <input name="name" value="<?= e($edit['name'] ?? '') ?>" required maxlength="60" <?= !empty($edit['is_system']) ? 'readonly' : '' ?>></label>
      <label>Description <input name="description" value="<?= e($edit['description'] ?? '') ?>" maxlength="255"></label>
    </div>
    <label class="check"><input type="checkbox" name="is_privileged" value="1" <?= !empty($edit['is_privileged']) ? 'checked' : '' ?>> <span>Privileged role (administrator / root)</span></label>
    <h3>Permissions</h3>
    <div class="checkgrid">
    <?php foreach ($perms as $p): ?>
      <label class="check"><input type="checkbox" name="perms[]" value="<?= (int)$p['id'] ?>" <?= in_array((int)$p['id'], $editPerms, true) ? 'checked' : '' ?>>
        <span><code><?= e($p['code']) ?></code><br><small class="muted"><?= e($p['description']) ?></small></span></label>
    <?php endforeach; ?>
    </div>
    <button class="btn primary"><?= $edit ? 'Save role' : 'Create role' ?></button>
    <?php if ($edit): ?><a class="btn ghost" href="roles.php">Cancel</a><?php endif; ?>
  </form>
</div>
<?php page_footer();
