<?php
/**
 * One-time installer. Run from the command line:
 *   C:\xampp\php\php.exe C:\xampp\htdocs\iam\install.php [admin_username]
 * Creates the tables, permissions, built-in roles and the first administrator.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Run install.php from the command line.');
}
require __DIR__ . '/includes/bootstrap.php';

$pdo = db();
foreach (array_filter(array_map('trim', explode(';', preg_replace('/^--.*$/m', '', file_get_contents(__DIR__ . '/sql/schema.sql'))))) as $stmt) {
    $pdo->exec($stmt);
}
echo "Schema ready.\n";

$permissions = [
    'users.view'    => 'View users, their status and access',
    'users.manage'  => 'Create, edit, disable, unlock, delete users and reset passwords',
    'roles.manage'  => 'Manage system roles and assign them to users',
    'apps.manage'   => 'Register applications and define application roles',
    'access.assign' => 'Grant and revoke application roles for users',
    'audit.view'    => 'View the audit log',
    'notify.run'    => 'Run the password-expiry notification job',
];
foreach ($permissions as $code => $desc) {
    q('INSERT INTO iam_permissions (code, description) VALUES (?,?) ON DUPLICATE KEY UPDATE description = VALUES(description)', [$code, $desc]);
}
$permIds = q('SELECT code, id FROM iam_permissions')->fetchAll(PDO::FETCH_KEY_PAIR);

$roles = [
    'Administrator'  => ['Full control of the IAM system (root / administrator)', 1, array_keys($permissions)],
    'User Manager'   => ['Manages user accounts and their application access', 0, ['users.view', 'users.manage', 'access.assign']],
    'Access Manager' => ['Manages applications, application roles and access grants', 0, ['users.view', 'apps.manage', 'access.assign']],
    'Auditor'        => ['Read-only review of users, access and the audit log', 0, ['users.view', 'audit.view']],
];
foreach ($roles as $name => [$desc, $priv, $perms]) {
    $rid = q('SELECT id FROM iam_roles WHERE name = ?', [$name])->fetchColumn();
    if (!$rid) {
        q('INSERT INTO iam_roles (name, description, is_privileged, is_system, created_at) VALUES (?,?,?,1,?)', [$name, $desc, $priv, now()]);
        $rid = db()->lastInsertId();
        foreach ($perms as $p) {
            q('INSERT IGNORE INTO iam_role_permissions (role_id, permission_id) VALUES (?,?)', [$rid, $permIds[$p]]);
        }
    }
}
echo "Permissions and built-in roles ready.\n";

if ((int)q('SELECT COUNT(*) FROM iam_users')->fetchColumn() === 0) {
    $username = $argv[1] ?? 'admin';
    if ($err = validate_username($username)) {
        exit($err . "\n");
    }
    $admin = ['username' => $username, 'first_name' => 'System', 'last_name' => 'Administrator'];
    $temp = generate_temp_password($admin, true);
    q(
        'INSERT INTO iam_users (username, first_name, last_name, password_hash, password_changed_at, must_change_password, created_at) VALUES (?,?,?,?,?,1,?)',
        [$username, $admin['first_name'], $admin['last_name'], '!', now(), now()]
    );
    $uid = (int)db()->lastInsertId();
    set_user_password($uid, $temp, true);
    $adminRole = q("SELECT id FROM iam_roles WHERE name = 'Administrator'")->fetchColumn();
    q('INSERT INTO iam_user_roles (user_id, role_id, assigned_at) VALUES (?,?,?)', [$uid, $adminRole, now()]);
    q(
        'INSERT INTO iam_audit_log (user_id, username, action, target, details, ip, created_at) VALUES (?,?,?,?,?,?,?)',
        [$uid, 'system', 'install', $username, 'Initial administrator created', 'cli', now()]
    );
    echo "\nAdministrator created.\n  User ID:            $username\n  Temporary password: $temp\n";
    echo "You must change this password at first logon.\n";
} else {
    echo "Users already exist; no administrator created.\n";
}
