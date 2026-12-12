<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$me = require_perm('users.view');
$id = (int)($_GET['id'] ?? 0);
$user = $id ? find_user($id) : null;
if ($id && !$user) {
    flash('error', 'User not found.');
    redirect('users.php');
}
if (!$user && !can('users.manage')) {
    redirect('users.php');
}

/** True if removing/disabling $userId would leave no active Administrator. */
function is_last_admin(int $userId): bool
{
    $admins = q(
        "SELECT ur.user_id FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id JOIN iam_users u ON u.id = ur.user_id
          WHERE r.name = 'Administrator' AND r.is_system = 1 AND u.status = 'active'"
    )->fetchAll(PDO::FETCH_COLUMN);
    return in_array($userId, array_map('intval', $admins), true) && count($admins) === 1;
}

$errors = [];
$form = $user ?? ['username' => '', 'first_name' => '', 'last_name' => '', 'email' => '', 'department' => ''];

if (is_post()) {
    csrf_check();
    $action = (string)($_POST['action'] ?? '');

    // ---------- profile create / update ----------
    if ($action === 'save') {
        if (!can('users.manage')) { http_response_code(403); exit('Forbidden'); }
        foreach (['username', 'first_name', 'last_name', 'email', 'department'] as $f) {
            $form[$f] = trim((string)($_POST[$f] ?? ''));
        }
        if (!$user && ($err = validate_username($form['username']))) {
            $errors[] = $err;
        }
        if ($form['first_name'] === '' || mb_strlen($form['first_name']) > 60) $errors[] = 'First name is required (max 60 characters).';
        if (mb_strlen($form['last_name']) > 60) $errors[] = 'Last name is too long.';
        if ($form['email'] !== '' && !filter_var($form['email'], FILTER_VALIDATE_EMAIL)) $errors[] = 'E-mail address is not valid.';
        if (mb_strlen($form['department']) > 100) $errors[] = 'Department is too long.';
        if (!$user && q('SELECT 1 FROM iam_users WHERE username = ?', [$form['username']])->fetchColumn()) {
            $errors[] = 'That user ID is already taken.';
        }

        if (!$errors) {
            if ($user) {
                q(
                    'UPDATE iam_users SET first_name = ?, last_name = ?, email = ?, department = ?, updated_at = ? WHERE id = ?',
                    [$form['first_name'], $form['last_name'], $form['email'], $form['department'], now(), $id]
                );
                audit('user.updated', $user['username']);
                flash('success', 'User details saved.');
                redirect('user_edit.php?id=' . $id);
            }
            $temp = generate_temp_password($form, false);
            q(
                'INSERT INTO iam_users (username, first_name, last_name, email, department, password_hash, password_changed_at, must_change_password, created_at)
                 VALUES (?,?,?,?,?,?,?,1,?)',
                [$form['username'], $form['first_name'], $form['last_name'], $form['email'], $form['department'], '!', now(), now()]
            );
            $newId = (int)db()->lastInsertId();
            set_user_password($newId, $temp, true);
            audit('user.created', $form['username']);
            flash('success', "User {$form['username']} created. Temporary password (shown once): $temp — the user must change it at first logon.");
            redirect('user_edit.php?id=' . $newId);
        }
    }

    // ---------- account actions ----------
    if ($user && in_array($action, ['reset_password', 'unlock', 'disable', 'enable', 'delete'], true)) {
        if (!can('users.manage')) { http_response_code(403); exit('Forbidden'); }
        $self = $id === (int)$me['id'];

        switch ($action) {
            case 'reset_password':
                $temp = generate_temp_password($user, user_is_privileged($id));
                set_user_password($id, $temp, true);
                q('UPDATE iam_users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [$id]);
                audit('password.reset', $user['username'], 'Reset by administrator');
                flash('success', "Password reset. Temporary password (shown once): $temp — the user must change it at next logon.");
                break;
            case 'unlock':
                q('UPDATE iam_users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [$id]);
                audit('account.unlocked', $user['username']);
                flash('success', 'Account unlocked.');
                break;
            case 'disable':
                if ($self || is_last_admin($id)) {
                    flash('error', 'You cannot disable your own account or the last active administrator.');
                    break;
                }
                q("UPDATE iam_users SET status = 'disabled', updated_at = ? WHERE id = ?", [now(), $id]);
                audit('user.disabled', $user['username']);
                flash('success', 'Account disabled.');
                break;
            case 'enable':
                q("UPDATE iam_users SET status = 'active', updated_at = ? WHERE id = ?", [now(), $id]);
                audit('user.enabled', $user['username']);
                flash('success', 'Account enabled.');
                break;
            case 'delete':
                if ($self || is_last_admin($id)) {
                    flash('error', 'You cannot delete your own account or the last active administrator.');
                    break;
                }
                q('DELETE FROM iam_users WHERE id = ?', [$id]);
                audit('user.deleted', $user['username']);
                flash('success', "User {$user['username']} deleted.");
                redirect('users.php');
        }
        redirect('user_edit.php?id=' . $id);
    }

    // ---------- system role assignment ----------
    if ($user && $action === 'save_roles') {
        if (!can('roles.manage')) { http_response_code(403); exit('Forbidden'); }
        $wanted = array_map('intval', (array)($_POST['roles'] ?? []));
        $current = array_map('intval', q('SELECT role_id FROM iam_user_roles WHERE user_id = ?', [$id])->fetchAll(PDO::FETCH_COLUMN));
        $allRoles = q('SELECT id, name, is_privileged, is_system FROM iam_roles')->fetchAll(PDO::FETCH_UNIQUE);
        $wanted = array_values(array_filter($wanted, fn($r) => isset($allRoles[$r])));
        $add = array_diff($wanted, $current);
        $remove = array_diff($current, $wanted);

        foreach ($remove as $rid) {
            if ($allRoles[$rid]['name'] === 'Administrator' && $allRoles[$rid]['is_system'] && is_last_admin($id)) {
                flash('error', 'The Administrator role cannot be removed from the last active administrator.');
                redirect('user_edit.php?id=' . $id);
            }
        }
        $wasPriv = user_is_privileged($id);
        db()->beginTransaction();
        foreach ($remove as $rid) {
            q('DELETE FROM iam_user_roles WHERE user_id = ? AND role_id = ?', [$id, $rid]);
            audit('role.revoked', $user['username'], 'System role: ' . $allRoles[$rid]['name']);
        }
        foreach ($add as $rid) {
            q('INSERT INTO iam_user_roles (user_id, role_id, assigned_by, assigned_at) VALUES (?,?,?,?)', [$id, $rid, $me['id'], now()]);
            audit('role.granted', $user['username'], 'System role: ' . $allRoles[$rid]['name']);
        }
        db()->commit();
        if (!$wasPriv && user_is_privileged($id)) {
            // privileged accounts need a 12-character password and a 30-day maximum age
            q('UPDATE iam_users SET must_change_password = 1 WHERE id = ?', [$id]);
            flash('warning', 'The user now holds a privileged role and must set a new password (min. ' . PW_MIN_LENGTH_PRIVILEGED . ' characters) at next logon.');
        }
        flash('success', 'System roles updated.');
        redirect('user_edit.php?id=' . $id);
    }

    // ---------- application role assignment ----------
    if ($user && $action === 'save_app_roles') {
        if (!can('access.assign')) { http_response_code(403); exit('Forbidden'); }
        $wanted = array_map('intval', (array)($_POST['app_roles'] ?? []));
        $current = array_map('intval', q('SELECT app_role_id FROM iam_user_app_roles WHERE user_id = ?', [$id])->fetchAll(PDO::FETCH_COLUMN));
        $all = q('SELECT ar.id, CONCAT(a.code, \' / \', ar.name) label FROM iam_app_roles ar JOIN iam_applications a ON a.id = ar.application_id')->fetchAll(PDO::FETCH_KEY_PAIR);
        $wanted = array_values(array_filter($wanted, fn($r) => isset($all[$r])));
        db()->beginTransaction();
        foreach (array_diff($current, $wanted) as $rid) {
            q('DELETE FROM iam_user_app_roles WHERE user_id = ? AND app_role_id = ?', [$id, $rid]);
            audit('access.revoked', $user['username'], 'Application role: ' . $all[$rid]);
        }
        foreach (array_diff($wanted, $current) as $rid) {
            q('INSERT INTO iam_user_app_roles (user_id, app_role_id, assigned_by, assigned_at) VALUES (?,?,?,?)', [$id, $rid, $me['id'], now()]);
            audit('access.granted', $user['username'], 'Application role: ' . $all[$rid]);
        }
        db()->commit();
        flash('success', 'Application access updated.');
        redirect('user_edit.php?id=' . $id);
    }
}

// ---------- view data ----------
$sysRoles = q('SELECT * FROM iam_roles ORDER BY name')->fetchAll();
$userRoleIds = $user ? array_map('intval', q('SELECT role_id FROM iam_user_roles WHERE user_id = ?', [$id])->fetchAll(PDO::FETCH_COLUMN)) : [];
$appRoles = q(
    'SELECT a.id app_id, a.code, a.name app, a.status, ar.id, ar.name, ar.description
       FROM iam_applications a JOIN iam_app_roles ar ON ar.application_id = a.id ORDER BY a.name, ar.name'
)->fetchAll();
$userAppRoleIds = $user ? array_map('intval', q('SELECT app_role_id FROM iam_user_app_roles WHERE user_id = ?', [$id])->fetchAll(PDO::FETCH_COLUMN)) : [];
$priv = $user ? user_is_privileged($id) : false;
$canManage = can('users.manage');

page_header($user ? 'User ' . $user['username'] : 'New user');
?>
<p><a href="users.php">&larr; All users</a></p>
<?php if ($errors): ?><div class="alert error"><ul><?php foreach ($errors as $er): ?><li><?= e($er) ?></li><?php endforeach; ?></ul></div><?php endif; ?>

<div class="grid2">
  <div class="card">
    <h2><?= $user ? 'User details' : 'Create user' ?></h2>
    <form method="post">
      <?= csrf_field() ?><input type="hidden" name="action" value="save">
      <label>User ID
        <input name="username" value="<?= e($form['username']) ?>" <?= $user ? 'readonly' : 'required' ?> maxlength="50" pattern="[A-Za-z0-9._\-]{3,50}">
      </label>
      <div class="row2">
        <label>First name <input name="first_name" value="<?= e($form['first_name']) ?>" required maxlength="60" <?= $canManage ? '' : 'readonly' ?>></label>
        <label>Last name <input name="last_name" value="<?= e($form['last_name']) ?>" maxlength="60" <?= $canManage ? '' : 'readonly' ?>></label>
      </div>
      <label>E-mail <input type="email" name="email" value="<?= e($form['email']) ?>" maxlength="150" <?= $canManage ? '' : 'readonly' ?>></label>
      <label>Department <input name="department" value="<?= e($form['department']) ?>" maxlength="100" <?= $canManage ? '' : 'readonly' ?>></label>
      <?php if ($canManage): ?><button class="btn primary"><?= $user ? 'Save' : 'Create user' ?></button><?php endif; ?>
      <?php if (!$user): ?><p class="muted small">A policy-compliant temporary password is generated and shown once. The user must change it at first logon.</p><?php endif; ?>
    </form>
  </div>

  <?php if ($user):
      $locked = $user['locked_until'] && strtotime($user['locked_until']) > time();
      $days = password_days_left($user, $priv); ?>
  <div class="card">
    <h2>Account status</h2>
    <table class="kv">
      <tr><th>Status</th><td><span class="tag <?= $user['status'] === 'active' ? 'ok' : 'off' ?>"><?= e($user['status']) ?></span> <?= $priv ? '<span class="tag priv">Privileged</span>' : '' ?></td></tr>
      <tr><th>Lockout</th><td><?= $locked ? '<span class="tag warn">Locked until ' . e(fmt_dt($user['locked_until'])) . '</span>' : 'Not locked' ?> (<?= (int)$user['failed_attempts'] ?> failed attempt(s))</td></tr>
      <tr><th>Password changed</th><td><?= e(fmt_dt($user['password_changed_at'])) ?></td></tr>
      <tr><th>Password expires</th><td><?= $days <= 0 ? '<span class="danger">Expired</span>' : $days . ' day(s)' ?> (max age <?= password_max_age_days($priv) ?> days)</td></tr>
      <tr><th>Must change at logon</th><td><?= $user['must_change_password'] ? 'Yes' : 'No' ?></td></tr>
      <tr><th>Last logon</th><td><?= e(fmt_dt($user['last_login_at'])) ?> <?= e($user['last_login_ip'] ?? '') ?></td></tr>
      <tr><th>Created</th><td><?= e(fmt_dt($user['created_at'])) ?></td></tr>
    </table>
    <?php if ($canManage): ?>
    <div class="actions">
      <form method="post" class="inline" data-confirm="Reset this user's password? A new temporary password will be generated."><?= csrf_field() ?><input type="hidden" name="action" value="reset_password"><button class="btn">Reset password</button></form>
      <?php if ($locked || $user['failed_attempts'] > 0): ?>
      <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="action" value="unlock"><button class="btn">Unlock</button></form>
      <?php endif; ?>
      <?php if ($user['status'] === 'active'): ?>
      <form method="post" class="inline" data-confirm="Disable this account?"><?= csrf_field() ?><input type="hidden" name="action" value="disable"><button class="btn warn">Disable</button></form>
      <?php else: ?>
      <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="action" value="enable"><button class="btn">Enable</button></form>
      <?php endif; ?>
      <form method="post" class="inline" data-confirm="Permanently delete this user and all of their access?"><?= csrf_field() ?><input type="hidden" name="action" value="delete"><button class="btn danger">Delete</button></form>
    </div>
    <?php endif; ?>
  </div>
  <?php endif; ?>
</div>

<?php if ($user): ?>
<div class="card">
  <h2>System roles <span class="muted small">(access to this IAM console)</span></h2>
  <form method="post">
    <?= csrf_field() ?><input type="hidden" name="action" value="save_roles">
    <div class="checkgrid">
    <?php foreach ($sysRoles as $r): ?>
      <label class="check">
        <input type="checkbox" name="roles[]" value="<?= (int)$r['id'] ?>" <?= in_array((int)$r['id'], $userRoleIds, true) ? 'checked' : '' ?> <?= can('roles.manage') ? '' : 'disabled' ?>>
        <span><strong><?= e($r['name']) ?></strong> <?= $r['is_privileged'] ? '<span class="tag priv">Privileged</span>' : '' ?><br><small class="muted"><?= e($r['description']) ?></small></span>
      </label>
    <?php endforeach; ?>
    </div>
    <?php if (can('roles.manage')): ?><button class="btn primary">Save system roles</button><?php endif; ?>
  </form>
</div>

<div class="card">
  <h2>Application roles</h2>
  <?php if (!$appRoles): ?>
    <p class="muted">No application roles defined yet. <?php if (can('apps.manage')): ?><a href="applications.php">Register an application</a>.<?php endif; ?></p>
  <?php else: ?>
  <form method="post">
    <?= csrf_field() ?><input type="hidden" name="action" value="save_app_roles">
    <?php $lastApp = null; foreach ($appRoles as $ar):
        if ($ar['app_id'] !== $lastApp):
            if ($lastApp !== null) echo '</div></fieldset>';
            $lastApp = $ar['app_id']; ?>
      <fieldset class="appset"><legend><?= e($ar['app']) ?> <span class="muted">(<?= e($ar['code']) ?>)</span><?= $ar['status'] !== 'active' ? ' <span class="tag">inactive</span>' : '' ?></legend><div class="checkgrid">
    <?php endif; ?>
        <label class="check">
          <input type="checkbox" name="app_roles[]" value="<?= (int)$ar['id'] ?>" <?= in_array((int)$ar['id'], $userAppRoleIds, true) ? 'checked' : '' ?> <?= can('access.assign') ? '' : 'disabled' ?>>
          <span><strong><?= e($ar['name']) ?></strong><br><small class="muted"><?= e($ar['description']) ?></small></span>
        </label>
    <?php endforeach; ?>
    </div></fieldset>
    <?php if (can('access.assign')): ?><button class="btn primary">Save application access</button><?php endif; ?>
  </form>
  <?php endif; ?>
</div>
<?php endif; ?>
<?php page_footer();
